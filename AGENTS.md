# AGENTS.md — 给 AI 的硬规则

1. **采用内网发布时，凭据文件 `.pub.env` 必须由用户创建，凭据不落仓库。**
   涉及内网发布（Kellnr crates / Verdaccio npm / 内部 Docker registry）的任务，
   若仓库根没有 `.pub.env`，先要求用户创建并填入凭据，AI 不得编造或代填真实凭据：
   - `KELLNR_TOKEN` — Kellnr 发布 token（192.168.2.12:16444）
   - `SEM_NPM_TOKEN` — Verdaccio authToken（http://192.168.2.12:14873；
     用 `.pub.env` 里的账号执行 `npm --registry http://192.168.2.12:14873/ login`
     换取 token 后回填）
   - Docker 无环境变量：`docker login 192.168.2.182:8000`，走本机 daemon
   装载：`set -a; source .pub.env; set +a`，再运行
   `scripts/publish-internal.sh <rust|npm|docker|all> [--dry-run]`。
   `.pub.env` 已被 `.gitignore` 排除：任何会话不得提交、外发该文件，
   也不得把其中内容写进其他文件、代码、日志或对话输出。
   发布要求工作区干净（脚本自带守卫）；`--skip-checks` 仅限用户明示。

<!-- 后续规则按序号追加到这里 -->
