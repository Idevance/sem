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

2. **传输安全（HTTPS / TLS 等）的实现安排在 SEM 2.0 之后。**
   Owner 决定（2026-12-04）：HTTPS、TLS 终结、前置 TLS Ingress（nginx 等反向代理）
   等传输安全相关的实现，须待 SEM 2.0 之后才做。在此之前 AI 不得：
   - 在 sem-server 中实现进程内 TLS / HTTPS，或为此引入依赖、配置项、迁移；
   - 实现或演练前置 TLS Ingress 方案（反向代理配置、部署验收脚本等）；
   - 把声明式的传输模式（如 `SEM_RUNNER_CHANNEL_MODE=https` + 令牌门禁）描述为
     「已实现的传输安全」，或把其部署验证标记为已通过。
   相关 finding 一律如实记录为「延期至 SEM 2.0 之后」，不得改写成已实现 / 已验证。
   另注（2026-12-04）：PR #20「Runner Secure Channel V1（SC-01，公钥替换传输安全）」
   是**独立的设计提案**，不属于本规则的实现，也不代表已批准实施；不得把它的内容
   混入 SEM 1.x / V1.0 的实现或合并队列，其安全设计审查（SC-01）单独进行。

<!-- 后续规则按序号追加到这里 -->
