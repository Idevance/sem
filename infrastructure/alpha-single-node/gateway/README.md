# api-gateway 接入（SEM 浏览器运维面）

- 路由：`sem.router.toml`（网关验证 JWT 后转发；浏览器路径前缀 `/v1/sem/ops/`，
  下游 `sem-server` 的 `/ops/sem/v1/`，协议 IVP-SEM-OPS-001）。
- 出口：`egress_map.sem-server.toml`（追加进网关主 toml 的 `[egress_map]`）。
- 装配与跨网络决策（gateway↔sem-server 分属 superpowers-full / ai-pm-alpha
  compose 网络）归 DEV-TASK-092；本目录只是待装配材料，`routes` 装配命令与
  pm-api 条目先例见 ai-pm 仓库 `infrastructure/alpha-single-node/gateway/`。
- 防御纵深：网关验过 JWT 不免除 SEM 侧自验（`ops::auth`，JWKS 同源
  token-service，issuer `superpowers-token-service`）。
