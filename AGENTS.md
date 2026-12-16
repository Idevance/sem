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


3. **SEM 只管理执行基础设施，不实现或替代专业 AI Agent。**
   SEM 的职责是 Runner/Computer 身份与生命周期、基础设施调度、执行绑定、消息投递、会话/运行时协调、资源预留及基础设施观察。SEM 不实现自己的编码 Agent、架构设计 Agent、技术研究 Agent、Agent Reasoning、Task Planner/Decomposer 或业务工作流；不得复制 Codex、Trae、Claude Code、DSH、OpenCode 等成熟工具的专业执行能力。
   - 业务 Task、需求分析与拆解、Task 类型/验收契约、审批、业务状态、成果接受及知识归档由 AI-PM 权威管理。
   - SEM 只传递和管理执行消息及运行时事实，不解释任务正文、不决定专业工作方法、不读取或写入 AI-PM/知识服务数据库，也不把业务 Task 状态镜像为 SEM 权威状态。
   - Runner 按 SEM 契约执行基础设施命令，并在本机启动/监督外部成熟 Agent 工具；Agent 自行通过 smark-mcp 获取 AI-PM 授权的任务上下文并提交进度与成果。SEM 不代替 Agent 调用业务 MCP，也不提供业务 Task API。
   - 任务可以是编码、架构设计、技术领域调查/比较/讨论、测试验证、审查或文档研究；这些是 AI-PM 的业务 Task 类型，不是 SEM 内部 Agent 类型。SEM 对任务内容保持不透明。
   - AI-PM 管理 Task、Delivery、附件及 Requirement、Design/ADR、Review 等业务流程。认知更新通过 CUT：每条用户确认的 CUT 默认同时分发给 KB、PC、ProjC，由各服务独立判断和维护自身权威事实；AI-PM 不预选认知目标，也不做全局知识分类、去重或冲突解决。SEM 只处理自身契约范围内的投递/运行时观察，不决定知识权威性或发布状态。


## Central Idevance documentation authority (mandatory)

- `Idevance/dev-ai-om` is the single authoritative home for Idevance project-level architecture, Owner decisions, requirements, plans, cross-repository protocols, security/governance policies, audits and reviews.
- Read and follow the [Documentation Authority and Migration Policy](https://github.com/Idevance/dev-ai-om/blob/main/docs/governance/DOCUMENTATION-AUTHORITY-AND-MIGRATION-POLICY.md) and the [Cross-Repository Documentation Migration Register](https://github.com/Idevance/dev-ai-om/blob/main/docs/governance/CROSS-REPOSITORY-DOCUMENTATION-MIGRATION-REGISTER.md).
- Local source code, migrations/schema-as-coded, tests, CI and runtime/host evidence remain authoritative for facts they directly prove. Local build/test/operation instructions and provider-owned machine-readable schemas may remain here when implementation-specific and linked to their central parent/Protocol ID.
- Local project-level design, ADR, policy or protocol documents are migration sources, not competing authorities. Do not create or update a conflicting local project-level decision. When a central document governs, follow it; when the central migration/approval is incomplete or a material conflict exists, stop the affected work and raise it for central resolution.
- Migration is document-by-document: read the complete source, preserve its status and provenance, rewrite reusable content under `dev-ai-om` rules, update central indexes, and leave a concise local pointer. Do not blindly copy, silently rewrite history, or delete source evidence.
- This rule does not make a Draft/Proposed central document implementation authorization and does not waive existing security, review, Task or Owner approval gates.


## Cross-repository protocol registry (mandatory)

- Central Idevance protocol registry: https://github.com/Idevance/dev-ai-om/tree/main/protocol
- Before designing, implementing, changing, testing or reviewing communication across repositories, services, processes, agents, Runner, MCP or independently deployed programs, consult the central [Protocol Catalog](https://github.com/Idevance/dev-ai-om/blob/main/protocol/catalog/README.md) and the exact Protocol ID specification.
- This includes HTTP/REST, RPC, events/message buses, webhooks, MCP/tool calls, streaming, CLI/process invocation, file/artifact handoff and agent task handoff.
- Record the Protocol ID and version in the Task/PR/change description. Identify whether this repository is provider, consumer or both.
- If no matching protocol exists, create a Draft from the central protocol template and register it in the catalog before implementing the integration. Mark unknowns TBD; never guess fields, auth semantics, retries, idempotency or lifecycle behavior.
- Every externally observable contract change updates the central detailed protocol record and the provider-owned machine-readable schema (OpenAPI/JSON Schema/AsyncAPI/protobuf/etc.) in the same coordinated change. Notify affected consumers and document compatibility, rollout and rollback.
- The provider owns the semantics of its API, event, resource or command. Consumers must not silently redefine them. A protocol record being present does not mean it is Approved or Active.
- Keep local schemas, generated clients and conformance tests in the owning implementation repository, linked to the central Protocol ID. Do not create an unlinked competing contract copy.
- Do not implement against Draft/Proposed protocols unless a Task explicitly authorizes a bounded prototype and labels it non-production.
