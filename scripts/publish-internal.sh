#!/usr/bin/env bash
# publish-internal.sh — 发布 SEM SDK 与镜像到公司内部源服务器。
#
# 目标源(全部显式声明,禁止任何隐式回退到公网 registry):
#   - Rust crates  -> Kellnr   sparse+http://192.168.2.12:16444/api/v1/crates/  (registry 名: kellnr)
#   - npm 包       -> Verdaccio http://192.168.2.12:14873/
#   - Docker 镜像  -> zhcoder-docker-registry.com:8000 (IP: 192.168.2.182:8000)
#
# 安全守则(沿 lmms sdk-publish 同款规则):
#   1. 目标 registry 必须显式且非空才允许发布;拒绝默认回退 crates.io / npmjs.org / Docker Hub。
#   2. 凭据只来自环境变量,绝不写入本仓库:
#        KELLNR_TOKEN   (或 CARGO_REGISTRY_KELLNR_TOKEN) — Kellnr 发布 token
#        SEM_NPM_TOKEN  — Verdaccio 发布 token
#   3. 发布顺序: 被依赖方在前(sem-protocol -> sem-sdk)。
#   4. 版本一致性: 以 sdks/rust 根 Cargo.toml 的 workspace.version 为准,
#      npm 包版本必须与之相同(单一版本口径)。
#
# 用法:
#   scripts/publish-internal.sh <rust|npm|docker|all> [--dry-run] [--skip-checks]
#
#   --dry-run   只执行打包/校验,不做真正的 publish/push
#   --skip-checks  跳过"未提交改动/工作区干净"守卫(默认开启,发布必须干净)
#
# Docker 现状守卫: cognivance-sem 尚无服务端实现(骨架 PR#1 未合入),
# docker/ 目录暂无 Dockerfile —— docker 子命令会明确报错引导,而不是默默跳过。

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_WS="$REPO_ROOT/sdks/rust"
NPM_PKG="$REPO_ROOT/sdks/typescript/ops-client"
DOCKER_DIR="$REPO_ROOT/docker"

# ---------------------------------------------------------------------------
# 内部源地址(显式常量;域名/IP 形式均为内网地址,无公网回退)
# ---------------------------------------------------------------------------
NPMRC_TMP=""

KELLNR_INDEX="sparse+http://192.168.2.12:16444/api/v1/crates/"
VERDACCIO_REGISTRY="http://192.168.2.12:14873/"
DOCKER_REGISTRY_DOMAIN="zhcoder-docker-registry.com:8000"
DOCKER_REGISTRY_IP="192.168.2.182:8000"
DOCKER_REPO="${DOCKER_REPO:-cognivance-sem}"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
log()  { printf '\033[1;34m[publish]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[publish]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[publish] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

workspace_version() {
  sed -n 's/^version = "\(.*\)"$/\1/p' "$RUST_WS/Cargo.toml" | head -1
}

npm_version() {
  # 不用 python:Windows python 不认 MSYS 的 /c/ 路径;sed 在三平台一致。
  sed -n 's/.*"version": "\([^"]*\)".*/\1/p' "$NPM_PKG/package.json" | head -1
}

require_clean_tree() {
  if [ "${SKIP_CHECKS:-0}" != "1" ]; then
    if [ -n "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no)" ]; then
      die "working tree has uncommitted changes — commit first, or pass --skip-checks"
    fi
  fi
}

# ---------------------------------------------------------------------------
# rust: sem-protocol -> sem-sdk -> Kellnr
# ---------------------------------------------------------------------------
publish_rust() {
  log "rust -> Kellnr ($KELLNR_INDEX)"
  local version; version="$(workspace_version)"
  [ -n "$version" ] || die "cannot read workspace version from sdks/rust/Cargo.toml"
  log "version: $version"

  if [ -z "${KELLNR_TOKEN:-}${CARGO_REGISTRY_KELLNR_TOKEN:-}" ]; then
    die "KELLNR_TOKEN (or CARGO_REGISTRY_KELLNR_TOKEN) is not set — refusing to publish without credentials"
  fi
  export CARGO_REGISTRY_KELLNR_TOKEN="${CARGO_REGISTRY_KELLNR_TOKEN:-$KELLNR_TOKEN}"

  # 发布必须在 sdks/rust 工作区内执行,依赖其 .cargo/config.toml 中的
  # [registries.kellnr] 定义(sparse index,与主平台消费侧一致)。
  cd "$RUST_WS"
  local dry=""
  [ "${DRY_RUN:-0}" = "1" ] && dry="--dry-run"

  # 顺序不可换:sem-sdk 依赖 sem-protocol,registry 上必须先有它。
  log "publishing sem-protocol $dry"
  cargo publish --registry kellnr -p cognivance-sem-protocol $dry
  log "publishing sem-sdk $dry"
  cargo publish --registry kellnr -p cognivance-sem-sdk $dry
  log "rust done (version $version)"
}

# ---------------------------------------------------------------------------
# npm: @cognivance-sem/ops-client -> Verdaccio
# ---------------------------------------------------------------------------
publish_npm() {
  log "npm -> Verdaccio ($VERDACCIO_REGISTRY)"
  local version; version="$(npm_version)"
  [ -n "$version" ] || die "cannot read version from ops-client/package.json"
  local rust_version; rust_version="$(workspace_version)"
  [ "$version" = "$rust_version" ] || die "version mismatch: npm $version != rust workspace $rust_version (single-version policy)"
  log "version: $version"

  if [ -z "${SEM_NPM_TOKEN:-}" ]; then
    die "SEM_NPM_TOKEN is not set — refusing to publish without credentials"
  fi
  command -v npm >/dev/null 2>&1 || die "npm not found on PATH"

  # 先构建:发布的 tarball 必须来自当前源码的产物。
  # 安装用 npm 而非 pnpm:pnpm v10+ 的构建脚本审批策略跨版本行为不一致
  # (v9 读 package.json 字段、v12 只读 pnpm-workspace.yaml 且报
  # ERR_PNPM_IGNORED_BUILDS),npm 最稳。发布包零运行时依赖,安装器解析
  # 差异不影响 tarball;--no-package-lock 不在仓内落 npm 锁文件。
  (cd "$NPM_PKG" && rm -rf node_modules && npm install --no-audit --no-fund --no-package-lock && npm run build)

  cd "$NPM_PKG"
  local dry=""
  if [ "${DRY_RUN:-0}" = "1" ]; then dry="--dry-run"; fi
  # 用临时 .npmrc 注入凭据,不落盘到仓库;发布目标显式指向 Verdaccio。
  NPMRC_TMP="$(mktemp)"
  {
    echo "registry=$VERDACCIO_REGISTRY"
    echo "//192.168.2.12:14873/:_authToken=$SEM_NPM_TOKEN"
    echo "always-auth=true"
  } > "$NPMRC_TMP"
  log "publishing @cognivance-sem/ops-client $dry"
  npm publish --registry "$VERDACCIO_REGISTRY" --userconfig "$NPMRC_TMP" --access public $dry
  rm -f "$NPMRC_TMP"
  log "npm done (version $version)"
}

# ---------------------------------------------------------------------------
# docker: docker/ 目录下每个 *.Dockerfile -> 内部 registry
# ---------------------------------------------------------------------------
publish_docker() {
  log "docker -> $DOCKER_REGISTRY_DOMAIN (=$DOCKER_REGISTRY_IP)"
  local version; version="$(workspace_version)"

  # 现状守卫:服务端实现(PR#1 骨架合入 + server 落地)之前没有可构建镜像。
  if [ ! -d "$DOCKER_DIR" ] || ! compgen -G "$DOCKER_DIR/*.Dockerfile" > /dev/null; then
    die "no images to publish: docker/ has no *.Dockerfile yet. \
The SEM server implementation (PR #1 skeleton) has not landed; add \
docker/<name>.Dockerfile with the server image, then re-run. \
See plan.md for the public-publishing roadmap and \
docs/integration/sem-sdks-integration-guide.md for the registry layout."
  fi

  command -v docker >/dev/null 2>&1 || die "docker not found on PATH"
  local dry=""
  [ "${DRY_RUN:-0}" = "1" ] && dry="(dry-run)"

  # 本机 daemon 对域名形式的 registry 有 pull/push EOF 坑(lmms v1.8.1 实测):
  # 构建/推送用 IP 形式,推完再打域名标签,使 compose/本地引用命中。
  local dfile
  for dfile in "$DOCKER_DIR"/*.Dockerfile; do
    local name; name="$(basename "$dfile" .Dockerfile)"
    local ip_tag="${DOCKER_REGISTRY_IP}/${DOCKER_REPO}/${name}:${version}"
    local domain_tag="${DOCKER_REGISTRY_DOMAIN}/${DOCKER_REPO}/${name}:${version}"
    log "building $ip_tag $dry"
    if [ "${DRY_RUN:-0}" != "1" ]; then
      docker build -f "$dfile" -t "$ip_tag" "$REPO_ROOT"
      log "pushing $ip_tag"
      docker push "$ip_tag"
      docker tag "$ip_tag" "$domain_tag"
      log "local alias: $domain_tag"
    fi
  done
  log "docker done (version $version)"
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
main() {
  local target="${1:-}"; shift || true
  DRY_RUN=0; SKIP_CHECKS=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) DRY_RUN=1 ;;
      --skip-checks) SKIP_CHECKS=1 ;;
      *) die "unknown option: $1 (valid: --dry-run, --skip-checks)" ;;
    esac
    shift
  done
  [ "${DRY_RUN:-0}" = "1" ] && log "dry-run mode: nothing will be published"

  case "$target" in
    rust)   require_clean_tree; publish_rust ;;
    npm)    require_clean_tree; publish_npm ;;
    docker) require_clean_tree; publish_docker ;;
    all)
      require_clean_tree
      publish_rust
      publish_npm
      publish_docker
      ;;
    ""|-h|--help)
      sed -n '2,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown target: $target (valid: rust, npm, docker, all)" ;;
  esac
}

main "$@"
