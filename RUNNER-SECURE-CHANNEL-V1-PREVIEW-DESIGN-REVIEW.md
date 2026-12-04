# RUNNER-SECURE-CHANNEL-V1-PREVIEW-DESIGN-REVIEW

- Status: **DESIGN REVIEW DELIVERED — 供项目负责人决策；不构成协议冻结、不构成实施授权、不修改路线图记录**
- Date: 2026-12-04
- 审查对象: SEM（Rust）↔ Windows Runner（C#）↔ Linux Runner（Rust）V1.0 Preview 最低安全通信（TCP 长连接）
- 输入: `RUNNER-SECURE-CHANNEL-V1-PREVIEW` 任务书；PR #20 SC-01 四份 Draft 文档（`9764b9c`）；三仓库代码现状审查报告 [docs/security/runner-secure-channel-v1-preview-audit.md](docs/security/runner-secure-channel-v1-preview-audit.md)
- 审查基线: smark-sem `main@b1ee501`；smark-window-runner `feat/windows-csharp-wpf-spike-01@71a9327`；smark-linux-runner `feat/linux-exec-gate-helper-v1@0dcd02d`；ai-pm `@9a14529a`

## 0. 结论（先行）

**READY_FOR_DESIGN_APPROVAL** —— 按本文件第 2/3/4 节的架构与选型、第 6 节的实施边界，本设计可以进入负责人审批；批准后按第 7 节分期实施，且 **任何运行时代码改动都发生在 P2 wire freeze + 独立密码学评审之后**。

批准的显式前提（缺一则应改判 CHANGES_REQUIRED）：

1. **D-04 修订决策记录先行**（§1.2：D-04 §3 "TLS 独立强制" 条款与无 TLS TCP 通道冲突）；
2. **AGENTS.md 规则 2 与 plan.md §4 的通道地位修订**（规则 2 现文只豁免 SC-01 "设计审查"，未豁免 V1.0 Preview 实现——见 §1.3）；
3. **SC-02 两道门槛**：C# Noise 库策略决定（§3.4）与「Noise IK + transcript 绑定 Ed25519 签名」组合、redeem HMAC 构造的独立密码学评审（§3.5）；
4. P1 前置修复（轮换双签名 v2、Runner 禁用路径、速率限制）先于通道运行时落地（§7）。

本设计不是生产级安全声明：全部"已有"能力至多 CI-verified，独立安全评审未做（`RUNNER-IDENTITY-SECURITY-REVIEW.md` §4.7），生产启用仍被该评审流程的 Production gate 阻塞。

---

## 1. 代码审查报告（交付 1/8）

完整版：[docs/security/runner-secure-channel-v1-preview-audit.md](docs/security/runner-secure-channel-v1-preview-audit.md)（每个事实带 file:line 证据；三条承重结论由主审独立复核）。要点：

### 1.1 与本设计直接相关的六个代码事实

| 事实 | 证据 | 设计含义 |
|---|---|---|
| Runner Identity V1 已完整落地 main（4 端点、PoP、原子兑换、版本 fencing、幂等、追加审计、跨语言向量） | 审查报告 §2.1–§2.2 | 身份信任锚/兑换/轮换的管理面与模式可复用，通道不另建身份注册表 |
| SEM 是**单全局** Service Identity 签名者；per-Runner SEM 身份不存在 | 审查报告 §2.3 断言 (a)（CONFIRMED） | per-Runner SEM 密钥注册表是全新构建项（任务书 §4.1 硬要求） |
| 轮换只有旧钥单签名，**无新钥 PoP** | 审查报告 §2.3 断言 (b)（CONFIRMED） | 必须新增版本化双签名契约（P1 前置），不得静默改 HTTP V1 DTO |
| **无任何撤销写入路径**（`RunnerStatus::Revoked` 是死代码面，只能手工改库） | 审查报告 §2.4（CONFIRMED） | 禁用 Runner（任务书 §4.6）需要新建 admin 路径 + 审计 |
| SEM↔Runner 业务派发/心跳/结果完全未实现；唯一监听是明文 HTTP；无 TLS/WSS/TCP | 审查报告 §2.5–§2.6、§2.8 | 通道是先行业务层的**地基**；V1.0 Preview 的受保护消息集 = bootstrap/身份/心跳/控制；派发仍受既有路线图决策约束（§1.4） |
| 两侧 Runner 仓库**零网络、零加密**代码（负向搜索确认）；可复用面是 supervisor 状态机（Win）与 exec-gate/cgroup 拘束栈（Linux） | 审查报告 §3.3、§4.3 | Runner 侧通道栈全部新建；插入点已明确（Ports.cs + App 组合根；daemon 化 + 库形态嵌入） |

### 1.2 文档-代码冲突（必须在批准时一并处置）

- **D-04 §3 冲突**：D-04 现文 "A valid Runner signature MUST NOT override a failed TLS trust/hostname check"（Runner↔SEM WSS 语境）。SC-01 的无 TLS TCP 通道按定义无法满足该条款 → wire freeze 前需要一份独立 D-04 修订决策记录，明确：通道以「管理员可信渠道分发的 per-Runner SEM 公钥固定 + 握手 transcript 绑定」替代「TLS 服务器认证」这一信任来源，并声明 `SEM-RUNNER-WSS-AUTH-V1` 域的 disposition（从未实现，通道采用新域前缀）。
- **Windows runner 的 `SEM-INTEGRATION.md`** 计划的是 WSS+TLS——先于 SC-01 决策，通道实施前必须修订其传输层表述，不得作为实现依据。
- `RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md` §3.1 "HTTPS is mandatory"：HTTPS 是部署契约要求而非已实现能力；本设计不变更该文档的地位。

### 1.3 治理边界（不擅自修改路线图）

AGENTS.md 规则 2（PR #19，2026-12-04）现文：传输安全实现安排在 SEM 2.0 之后，且明文将 PR #20 SC-01 定位为「独立设计提案，其安全设计审查（SC-01）单独进行，不得把它的内容混入 SEM 1.x / V1.0 的实现或合并队列」。本任务书即 owner 启动的该次审查；**本评审不改动 AGENTS.md/plan.md**，但把「通道纳入 V1.0 Preview 实现」所需的规则 2 与 plan.md §4.1 修订列为批准的显式前提（§0 条件 2）。plan.md §4.1 的 WSS 延期决策与本设计不冲突（TCP 安全通道 ≠ WSS，WSS 评估仍在 2.0）。

### 1.4 派发边界澄清

README 现文将「Runner 调度派发」列为 SEM 2.0 评估事项。本 V1.0 Preview 通道**不实现派发**：其受保护消息集限于 §4.4 中已存在或 Preview 必需的类别（bootstrap 兑换、认证、心跳、Runner 状态、会话控制、管理控制）；Task Dispatch/Ack/Progress/Result 的保护在协议中**预留**（消息类型与记录层约束已定义），待派发实现（独立决策）时强制走通道、无明文路径。这样通道交付不触碰既有派发延期决策。

### 1.5 上游消费者（AI-PM）影响

SEM↔Runner 通道对 AI-PM **代码零改动**（AI-PM 只可达 SEM、从不直连 Runner；SDK 三操作 + D-04 双签不变）。唯一跟进点：若通道/派发引入新的 `infrastructure_state` 字符串，AI-PM 的 `classify_sem_state` 词表需同步（`sem_dispatch.rs:305-317`）。Preview 阶段不引入新状态词，无跟进。

---

## 2. V1.0 Preview 推荐安全架构（交付 2/8）

### 2.1 身份与信任层级

```
D-04 Service Identity（部署级信任根，现状保留）
 └─(签名绑定语句, 管理员可信渠道分发)─▶ per-Runner SEM Channel Identity（新）
      ├─ Ed25519 身份/签名密钥对（签绑定语句、轮换授权、会话结果）
      └─ X25519 通道静态密钥对（Noise responder static；公钥由其 Ed25519 签名绑定）
Runner（每关系独立，现状模型保留）
 ├─ Ed25519 Runner Identity（现有注册/轮换/恢复语义不变）
 └─ X25519 通道静态密钥对（首启生成，Ed25519 PoP 签名绑定，随注册请求提交）
```

- 任务书 §4.1 模型逐条满足：独立 Runner 密钥对 ✓（现状）；per-关系 SEM 密钥对 ✓（新建注册表）；私钥不出主机 ✓（仅公钥+签名证明上网）；单 Runner 泄露不波及他者 ✓（per-关系密钥）；**禁止全局签名密钥回退** ✓（signer resolver 按关系查找，缺失即 fail-closed，不回退 D-04 根或全局 key）。
- D-04 根只用于：签发/验证 per-Runner 绑定语句（enrollment bundle 与轮换信任锚），**不得作为通道握手签名者**（与 PR #20 §16.1 一致）。
- 密钥分离：Ed25519（签名）/ X25519（DH）/ 会话流量密钥（AEAD）三用途独立，禁止 Ed25519↔X25519 转换（PR #20 §5.2 约束保留）。会话密钥仅存内存，永不持久化。

### 2.2 存储（V1.0 Preview 最低实现）

- SEM 侧 per-Runner 密钥：OS 保护文件或进程内 secret store（Preview 用文件：显式权限 0600/父目录校验（Unix），Windows 用 ACL 脚本前置 + `SEM_SERVICE_KEY_MUST_EXIST` 同款 fail-closed 语义的 per-key 变体）；文件格式沿用 service_key.rs 的 versioned JSON（key_id/version/公钥/指纹），**私钥字节绝不落业务表/日志/API 响应**。备份/恢复：管理员手动加密备份 + 恢复时指纹比对（PR #20 §16.4 契约），自动化备份体系延期 V2.0。
- Runner 侧：Linux = 0600 权限收紧的用户目录文件（沿用 profile_store.rs 的 0600 原子写模式）；Windows = DPAPI（`CryptProtectData`，CurrentUser 作用域）加密文件 + 显式 ACL（现状状态目录无 ACL 加固，需一并收紧）。
- 密钥文件权限测试进入验收矩阵（§8）。

### 2.3 首次 Enrollment（管理员可信渠道，禁 TOFU）

采用 PR #20 §16.2 + §17.1 的已确认方向，收敛为 Preview 版六步（细节与差异）：

1. 管理员经认证管理面创建绑定 `ComputerId + RunnerId` 的 enrollment intent；**SEM 预生成 per-Runner SEM 身份（Ed25519 + X25519）**并落库（Active 前 Pending）。
2. Runner 本机生成 Ed25519 身份（私钥不出主机）+ X25519 通道静态对；产出注册请求（两者公钥 + X25519 公钥的 Ed25519 PoP 签名 + fresh request_id）。
3. 管理员导入请求：SEM 验 PoP、把 Runner 双公钥指纹**原子绑定**到 intent（不可改指）。
4. SEM 产出签名配置包 bundle：协议/配置版本、D-04 根公钥指纹、per-Runner SEM 双公钥的 Ed25519 签名绑定语句（含 audience、endpoint authority、ComputerId/RunnerId、Runner 公钥指纹、key 版本、有效期、bundle/request ID）、一次性 enrollment 授权密文材料（≥256-bit CSPRNG，只存 verifier/派生密钥，单用、限时、限定关系与 Runner 指纹）。
5. 管理员经可信部署渠道交付（配置管理/受控工件通道/物理介质）；**TCP 连接不是分发渠道**。授权材料与签名 bundle 可同渠道但必须按秘密对待（不落日志/截图面）。
6. **Redeem（channel 内挑战响应，§3.5 独立评审对象）**：Runner 建 TCP → Noise IK 握手（SEM 用 per-Runner 静态自证；Runner 静态已在步骤 3 绑定）→ SEM 出签名 challenge（绑定元组+nonce+expiry）→ Runner 先验 SEM 签名与全部绑定字段，**验证通过前不透露任何授权证明** → 提交 Ed25519 PoP 签名 + 授权密钥 HKDF-SHA-256 派生、challenge 绑定的 HMAC-SHA-256 证明（授权秘密与派生密钥不上网）→ SEM 原子消费 + 状态迁移 → 返回绑定 request/challenge 的签名结果。重放 bundle 幂等拒绝；被盗 bundle（无授权秘密）无法兑换；错误兑换不改变 active 身份状态。

与现状 HTTP `/internal/runner/v1/enrollments/redeem` 的关系：**保留不动**（HTTP V1 契约不变）；channel redeem 是并行新增流程，D-04 根与全局 key 均不得充当其签名者。

### 2.4 通道协议形态（概要；字节级冻结属 SC-02）

- **帧层**：`magic + version + type + length` 定长头，长度先于分配校验，硬上限（建议 1 MiB，与现有 payload 上限一致）；握手帧/记录帧/关闭帧类型；truncated/oversized/unknown/trailing 一律 fail-closed 关闭。
- **握手**：Noise **IK**（ initiator=Runner：双方静态已知）+ 握手 payload 携带语义绑定元组与 Ed25519 签名（§3.2）；`protocol_name` 进握手哈希（Noise 固有）→ 禁降级。
- **记录层**：snow TransportState 方向密钥+内建 nonce/序列；记录头（type/length）作 AEAD AAD；严格单向递增；重复/乱序/跨会话帧解密失败即断连并审计；上限内重连，无自动降级路径。
- **会话**：连接即会话，断开即失效；无 session resumption、无中间 rekey（V1）；会话时长上限（建议 12h）到顶走干净重握手；心跳为应用层 ping/pong（与 TCP keepalive 分离），间隔/超时进配置。
- **重连**：一律全新握手 + 全新密钥；旧 session ID/generation 不恢复认证；已派发工作由既有 ownership 规则围栏（Runner 侧 DeliveryId dedup 已实现；SEM 侧 execution_id 幂等 + binding_epoch fence 已实现，输入侧随派发实现接入）。

### 2.5 撤销与禁用（V1 最低）

- 新增 admin 路径：`runner disable` / `enable` / per-Runner SEM key `rotate`/`revoke`（全部审计事件、操作者、原因入追加审计表）。
- 生效模型（单节点如实声明）：disable 提交 → DB 持久化先行 → 同进程会话注册表即时标死并尽力发送签名 close 帧 → 此后该关系的握手被拒（密钥查找 fail-closed）+ 该会话任何后续帧被拒。**边界**：单节点内即时（命令提交即拒）；跨节点/分区行为不承诺 5 秒全局 SLA（任务书明示 V1 不强制）；Runner 端对 close 帧只作为快速失败提示，**不以收不到 close 为安全依赖**——重连必然重新认证，被禁 Runner 重连即被拒。
- 网络分区：SEM 侧所有准入点（握手/redeem/心跳/控制）同步查库当前状态，不存在"离线期间继续接受新任务"的路径（V1 无派发，风险面更小）。

### 2.6 观测与审计

沿用现有红线：日志只含连接/会话 ID、ComputerId/RunnerId、key_id/version、协议版本、握手结果码、peer 地址、时间戳；**私钥/会话密钥/授权秘密/明文 payload 永不进日志**（Windows 侧已有 SecretRedactor 两层机制可复用并扩展 deny-list）。安全审计事件：bundle 签发/消费、身份激活/禁用/恢复、SEM per-Runner key 轮换、认证失败类别（限流前聚合）、会话异常终止。高频记录流量不逐帧审计。

---

## 3. 协议选型比较（交付 3/8）

任务书 §4.3 两选项：A. TLS 1.3 双向认证；B. Noise 框架成熟握手模式。**只选其一，推荐 B（Noise IK）**。

### 3.1 维度对比

| 维度 | A. TLS 1.3 mTLS | B. Noise IK（推荐） |
|---|---|---|
| Rust 成熟实现 | rustls/tokio-rustls 成熟活跃 | snow 0.10.3（2026-12-01 发布，33.6M 下载，活跃维护，可换 ring resolver） |
| C# 成熟实现 | SslStream（Schannel/OpenSSL）成熟 | Noise.NET 自 2020-12 停更（rev 33，2.36M 下载）；Nethermind.Libp2p.Protocols.Noise v1.2.1 活跃但绑 libp2p 栈；NSec.Cryptography 26.4.0（22M 下载，活跃）可作原语层（见 §3.4 决策树） |
| 双向身份认证 | 证书双向 ✓ | 静态密钥互知互验 ✓ + Ed25519 签名显式互证（§3.2） |
| 公钥固定 | 需证书形态（pin 自签证书/CA）；引入证书生命周期 | 原生裸公钥 pin ✓，与现有管理员 bundle 模型同构 |
| 与 Ed25519 身份模型契合 | **差**：Schannel 不支持 Ed25519 证书（RFC 8410）→ Windows 端被迫引入第二套 ECDSA P-256 证书身份，违背 D-04 Ed25519-only 与"不建第二身份注册表"约束 | **好**：X25519 通道静态 + Ed25519 签名绑定，一套身份两层密钥，转换禁止 |
| 前向保密 | ✓（ECDHE） | ✓（IK: e,ee,es,se 全临时组合） |
| 会话密钥派生 | TLS key schedule | Noise HKDF（规范内建） |
| 重放防护 | 记录序号 ✓ | 方向 nonce + 严格递增（snow TransportState）✓ |
| 会话关闭/重连 | ✓；resumption 需显式关闭才满足"不得凭旧凭据恢复" | ✓；无 resumption 概念，天然全新握手 |
| 部署前提 | 证书签发/续期/吊销的最小 PKI 运营（任务书将"完整 PKI/证书管理"明确延期 V2.0——TLS 路线实质上提前引入该负担） | 无证书；管理员 bundle 即信任分发 |
| Windows 客户端兼容风险 | **高**：Schannel TLS 1.3 客户端证书支持随 Windows 版本差异明显（Win10 2004 引入 TLS 1.3 时不含客户端证书支持；Win11/Server 2022 起默认启用），跨客户机群需逐版本验证；.NET SslStream 行为受 OS 栈影响 | 低：纯托管代码，与 OS TLS 栈无关 |
| 跨语言互操作测试难度 | **高**：rustls×OpenSSL×Schannel 三方矩阵 + OS 版本敏感性 + 证书策略差异；负向量难以确定性复现 | **低**：官方 Noise 测试向量 + 自建语义向量逐字节确定；Rust/C# 双端对同一 fixture 集校验（现有 PROVENANCE 方法学直接沿用） |
| 维护成本重心 | 证书基础设施 + 三方 TLS 栈升级 | C# Noise 库选型与评审（一次性门槛）+ snow 跟版 |
| 审查依据 | RFC 8446 + OS 栈合规面 | Noise spec rev 34 + snow 官方向量；组合构造需独立评审（§3.5） |

### 3.2 推荐组合：Noise_IK_25519_ChaChaPoly_SHA256 + transcript 绑定 Ed25519 签名

- 选 `_25519_ChaChaPoly_SHA256` 套件：snow（`use-sha2`）与 NSec（SHA-256/ChaCha20Poly1305/X25519 齐备，BLAKE2s 缺）双端原语可同源自查。
- **握手语义绑定（强制，非可选）**：握手消息 payload 携带并经握手密钥认证：`protocol_name + profile_version + ComputerId + RunnerId + endpoint authority + 双方 key_id/key_version + audience`；msg2/msg3 各附一个 Ed25519 签名，签 `domain_separated_prefix || handshake_hash（至该消息为止）|| 绑定元组 canonical 序列化`——Runner 用其 Ed25519 身份签，SEM 用 per-Runner Ed25519 身份签。效果：中间人替换任一静态/元组 → 签名或 IK 验证失败；身份显式绑定到 ComputerId/RunnerId；"验证 per-Runner SEM 身份 / Runner 身份"成为每握手显式断言，而不只是静态密钥持有推定。
- 该组合是「规范内 Noise 模式 + 规范内 payload 签名」的构成，不是新协议发明；但其 transcript 字节级构造、域分隔标签、签名覆盖范围必须在 SC-02 定稿并经独立密码学评审后才可实现（任务书 §4.2 "提供独立审查依据" 的同一门槛）。

### 3.3 为什么不是 TLS 1.3（以及何时回头选它）

对本部署画像（内网 TCP、无证书运营前提、Ed25519 裸公钥身份、per-Runner pin、双语言、Preview 交付节奏），TLS 1.3 mTLS 的三项成本是决定性的：①证书生命周期运营实质提前引入 V2.0 才计划做的 PKI/证书管理；②Schannel/Ed25519 证书不兼容迫使 Windows 端建第二套证书身份，违背 §4.1 身份模型；③跨语言互操作矩阵随 OS 版本碎片化。**回选条件**（若 owner 提出）：客户强制要求标准传输合规审计、或企业已有证书基础设施且愿意承担双身份映射成本——届时改用「pinned 自签 ECDSA P-256 证书 mTLS + 现有 Ed25519 语义绑定保留在应用层」，作为独立决策重开评审，不默认切换。

### 3.4 C# Noise 库策略（SC-02 门槛决策，按序）

1. **首选验证**：`Nethermind.Libp2p.Protocols.Noise`（活跃，2026-12 仍在推提交）能否独立于 libp2p 会话栈使用 IK + `25519_ChaChaPoly_SHA256`——能，则直接采用。
2. **备选**：仓库内薄实现 Noise IK（仅该模式，非通用框架）基于 NSec.Cryptography 原语，全部通过官方 Noise 向量 + 自建跨语言向量，随 SC-02 独立评审。这不是发明协议（Noise 是公开受审协议、向量可判定），但属于「仓库内协议实现」，需要 owner 在知悉该性质的前提下批准。
3. **不建议**：采用停更的 Noise.NET（2020-12 起 no push；仅作为对照参考实现）。

### 3.5 Redeem 机制独立评审依据（任务书 §4.2 要求）

采用 PR #20 §17.1 构造（Ed25519 PoP 签名 + HKDF-SHA-256 派生证明密钥 + HMAC-SHA-256 challenge 绑定证明）。成熟度依据：全部原语为 RFC 2104/RFC 5869/Ed25519 标准构造，Rust（`hmac`+`sha2`+`ed25519-dalek`）与 C#（NSec 同原语）均有维护实现；组合的非标之处（HKDF salt/label、HMAC 覆盖字节、原子消费语义）列入 SC-02 评审清单逐项复核，评审否决时的替代构造必须保持同不变量集合（无 bearer 传输、先 SEM 认证后出证明、关系/指纹绑定、原子防重放）。

---

## 4. 最低安全要求 vs V2.0 延期清单（交付 4/8）

### 4.1 V1.0 Preview 必须满足（全部为验收项，见 §8）

1. 每 Runner 独立身份；per-关系 SEM 身份；私钥不出主机；无全局签名回退（fail-closed）。
2. 管理员可信渠道首次信任；禁 TOFU；禁明文可重用注册凭据；注册秘密不落日志。
3. 全部业务/控制/会话消息走 AEAD 认证加密；逐帧完整性+来源认证+严格序列；上限与 fail-closed；**无明文降级路径**。
4. 轮换：管理员触发 + 新钥 PoP（双签名 v2）+ 版本 fencing；旧钥失效后不能建立新会话；现有 HTTP V1 DTO 不变。
5. 撤销：admin 禁用 → 拒新连接 → 尽力断旧会话 → 审计；重连必须重新认证；单节点边界如实声明。
6. 断线重连全新握手；任务不重复执行由既有 dedup/fencing 承接；认证失败明确拒绝、不回退旧模式。
7. 速率限制：握手/redeem/challenge 按源+关系配额、失效挑战清理（现有缺口，通道上线前必须补齐——通道是长驻 TCP 面，DoS 成本高于现状）。
8. 密钥文件权限/ACL 验证（含 Windows DPAPI 作用域与 ACL 收紧）；私钥泄漏扫描进 CI。

### 4.2 V2.0 延期（Preview 不做、不宣称）

TPM/HSM 密钥保护；自动化双向轮换状态机（Preview 是管理员触发 + 双签名单步轮换）；完整 PKI/证书体系；多节点实时撤销同步与 5 秒全局 SLA；自动化密钥恢复/备份体系；密钥版本迁移兼容框架；异常行为检测；WSS 持久传输评估（plan.md §4.1 维持）；会话中间 rekey 与 resumption；每帧级审计。

### 4.3 明确非目标（与 PR #20 §12 一致）

不防端点失陷/恶意管理员/流量分析/阻塞 DoS；不做 Runner 私钥上送；不做自定义密码学原语；不把 Preview 描述为生产级安全。

---

## 5. 数据结构与接口变更建议（交付 5/8）

### 5.1 SEM（smark-sem）

- **新迁移**（编号顺延，全部过 0005 角色边界断言；审计类表走 `恰 S/I` 面）：
  - `runner_channel_sem_key`：`id, computer_id, runner_id, ed25519_public, x25519_public, key_id, key_version, fingerprint_sha256, status(pending/active/rotating/revoked), created_at, activated_at, revoked_at`；partial unique (computer_id, runner_id) WHERE active。
  - `channel_bundle`：`bundle_id, request_id, computer_id, runner_id, runner_key_fp, sem_key_id, payload_hash, authorization_verifier, expires_at, consumed_at, status`（授权材料只存 verifier/派生密钥，沿用 enrollment 码哈希模式）。
  - 审计表扩展：bundle 签发/消费、身份禁用/启用、SEM key 轮换、认证失败聚合、会话异常终止事件类型。
- **协议 crate**（`sem-protocol/src/channel.rs`）：新域前缀（如 `SEM-RUNNER-CHANNEL-V1\n`，与既有三域互斥）、帧常量、消息类型、**新错误码穷举集**（不复用/不改 27 个身份通道错误码的语义）、跨语言向量 fixtures。
- **应用层**：`IdentityPorts.signer` 单实例依赖 → `ChannelSignerResolver::for_relationship(computer_id, runner_id) -> Result<Signer, MissingPerRunnerKey>`（fail-closed 无全局回退）；会话注册表（内存）；`runner disable/enable`、`channel bundle issue/revoke`、`sem-channel-key rotate` admin CLI/管理端点（认证模型与现有 admin CLI 同级——本机受信操作员，远程管理认证仍是非目标）。
- **配置**：新增 `SEM_SECURE_CHANNEL_MODE`（`disabled` 默认 fail-closed / `enabled`）、`SEM_SECURE_CHANNEL_BIND`；**不动** `SEM_RUNNER_CHANNEL_MODE` 三态语义与告警。
- **HTTP V1 不变**；轮换 v2：`/internal/runner/v1/keys/rotations` 保留，新增 `KeyRotationPayloadV2`（`old_key_signature` + `new_key_signature` 双签名 + request_id 幂等），经 `schema_version` 区分，跨语言向量先行。

### 5.2 Linux Runner（smark-linux-runner）

- 新 daemon 二进制（如 `smark-runner-supervisor`）：tokio 监督循环嵌入现有库（launch_gate/cgroup/profile 不动，模块 doc 契约"无 SEM 传输"仅在 channel 客户端模块解除）。
- 身份存储：`~/.config/smark-runner/identity/`（0600 文件、原子写沿用 profile_store 模式）：`runner_ed25519.json`（现有生成语义）、`channel_x25519.json`、`sem_trust.json`（pinned per-Runner SEM 双公钥+绑定语句+根指纹）。
- 通道客户端 + redeem 流程；与 SEM CI 共享向量 fixture。

### 5.3 Windows Runner（smark-window-runner）

- 新工程 `WindowRunner.Sem`（ADR-001 预留名）：通道客户端 + redeem + 消息映射（`ExecutionRequest` 适配留待派发决策）。
- `Ports.cs` 新增端口：`IRunnerIdentityStore`（生成/加载/轮换 Runner Ed25519+X25519）、`ISemTrustStore`（pinned SEM 绑定语句）、`ISemTransport`（连接/握手/收发/关闭）——`App.OnStartup` 组合根注入，Supervisor 状态机零改动。
- 密钥存储：DPAPI CurrentUser 加密文件 + 显式 ACL 收紧（与状态/日志目录 ACL 加固同批落地）；`SEM-INTEGRATION.md` 传输表述修订（WSS→SC-01 结论）。

### 5.4 AI-PM

零代码改动；仅当未来引入新 `infrastructure_state` 词时同步 `classify_sem_state`（Preview 不引入）。

---

## 6. 分阶段实施计划（交付 6/8；等待批准后执行）

| 阶段 | 内容 | 出口判据 | 依赖 |
|---|---|---|---|
| **P0 治理（owner）** | 批准本设计；修订 AGENTS.md 规则 2、plan.md §4（通道纳入 V1.0 Preview 的记录）；签发 D-04 修订决策记录；决定 C# Noise 库策略（§3.4） | 四项记录落库 | 本评审 |
| **P1 SEM 身份前置** | 轮换 v2（双签名）+ Runner disable/enable + per-Runner SEM key 注册表迁移 + 速率限制/挑战配额/清理 | 全部带测试合入 main；HTTP V1 契约零变化（既有 CI+向量守护） | P0 |
| **P2 SC-02 wire spec（无运行时代码）** | 帧格式/IK profile/握手 payload/Ed25519 签名 transcript/HKDF-HMAC 参数/错误码/向量（正向+负向+跨语言）；**独立密码学评审**；wire freeze | 评审签署 + 向量冻结进 fixtures；两 Runner 仓库评审确认 | P0 |
| **P3 SEM 通道运行时** | TCP listener、握手状态机、会话注册表、channel redeem、撤销传播、审计、限流；负向测试全套 | CI 绿 + 15 条验收底线中 SEM 侧可测项全过 | P1+P2 |
| **P4 Linux Runner** | daemon + 身份存储 + 客户端 + redeem；与 SEM 互操作向量/集成测试 | Linux↔SEM 互操作测试过 | P2（可并行 P3 尾段）；先收敛 linux runner 自身未合 main 的 PR 栈 |
| **P5 Windows Runner** | `WindowRunner.Sem` + DPAPI 存储 + ACL 加固 + 客户端 + redeem；`SEM-INTEGRATION.md` 修订 | Windows↔SEM 互操作测试过 | P2；先落盘 windows runner 未提交加固 |
| **P6 验收与独立评审** | §8 矩阵全量执行（含双互操作、重放、MITM、撤销、重连、权限、泄漏扫描）；独立安全复审；owner 验收签署 | 15 条验收底线全过 + 复审无未处置 Critical/High | P3–P5 |

实施顺序理由：Linux 先于 Windows（Rust↔Rust 先打通互操作与向量工具链，C# 库风险后置到已验证协议上）；Runner 仓库自身的在途工作（linux 全部 PR Draft 未合 main、windows 未提交加固 + PR #2）必须先行收敛，避免通道建立在移动地基上。

**第一轮（本文件）未改任何运行时代码、迁移、部署配置与既有协议 DTO。** 实施授权是 P0 批准之后的独立 owner 决定。

---

## 7. 测试矩阵（交付 7/8）

| 类别（任务书 §六） | 具体测试 | 位置/阶段 |
|---|---|---|
| 正常握手 | IK 正向向量（官方+自建）、绑定元组逐字节断言、双 Ed25519 签名验证 | P2 向量 + P3/P4/P5 集成 |
| 未知公钥 | 未注册 X25519/Ed25519 静态 → 握手拒 + `CHANNEL_*` 错误码 + 审计 | P3 负向 |
| 错误身份绑定 | 元组错配（computer/runner/authority/audience 逐一替换）→ 拒 | P2 负向量 + P3 |
| 错误签名 | 篡改 Ed25519 签名/HMAC 证明 → 拒且不泄露区分信息（单一失败码） | P2/P3 |
| 中间人替换 | 双向静态替换、bundle 公钥替换、authority 替换 → 全拒；被盗 bundle 无授权秘密 → redeem 拒 | P2 负向量 + P3/P4/P5 |
| 重放 | 握手帧重放、记录帧重放、跨会话注入、challenge/授权重放（幂等拒绝） | P3 + 互操作 |
| 非法帧 | 截断/超限/未知类型/坏 magic/尾随字节 → 关闭+审计 | P3 |
| 超大消息 | ≥上限帧在分配前拒绝（内存曲线断言） | P3 |
| 密钥文件权限 | Unix 0600/父目录、Windows DPAPI+ACL 拒访路径、`*_MUST_EXIST` fail-closed | P3/P4/P5 |
| 私钥泄漏扫描 | 日志/错误/审计 fixture 扫描（seed/HMAC 密钥/授权秘密正则），Win 侧 SecretRedactor 扩展断言 | P3–P5 CI |
| 断线重连 | 杀连接→全新握手→旧帧不可解→旧 session/generation 不恢复 | P3/P4/P5 |
| Runner 撤销 | disable→拒新握手→旧会话拒帧→审计事件→enable 恢复；分区下重连即拒 | P3 + 互操作 |
| Windows↔SEM 互操作 | 同一向量集 + 真实回环集成（含 DPAPI 存取、ACL 拒绝、重连、撤销） | P5/P6 |
| Linux↔SEM 互操作 | 同上（0600、daemon 生命周期、exec-gate 拘束不回退） | P4/P6 |
| 任务重复派发/ownership | Runner 侧 DeliveryId dedup（既有测试回归）+ SEM 侧 execution_id 幂等/binding_epoch（既有测试回归）+ 通道层 generation 断言 | P6 回归 |

跨语言共享向量：官方 Noise IK 向量 + 自建语义绑定/负向变异向量，PROVENANCE 方法学沿用（Python 参考实现 + Rust 独立交叉验证 + C# 第三实现消费同一 fixture）。

---

## 8. 风险清单（交付 8/8）

| # | 风险 | 等级 | 缓解/处置 |
|---|---|---|---|
| R1 | C# Noise 库缺维护实现（Noise.NET 停更 6 年；Nethermind 版绑 libp2p） | **高** | §3.4 决策树 P0 决定；备选仓库内薄实现+官方向量+独立评审；最迟 P2 出口前落定，否则本评审降级 CHANGES_REQUIRED |
| R2 | Noise IK + 签名组合、redeem HMAC 构造的审查风险（组合正确性依赖 transcript 字节纪律） | **高** | SC-02 强制独立密码学评审先行；向量逐字节冻结；评审否决即回设计态 |
| R3 | 路线图冲突（AGENTS 规则 2 / plan.md §4 未修订即实施） | **高** | 列为批准显式前提；规则 2 未修订前不得开工 P1 之后任何阶段 |
| R4 | D-04 §3 TLS 条款冲突若未先行修订 → 协议自相矛盾 | 中 | P0 决策记录先行；wire freeze 检查单含该项 |
| R5 | Runner 仓库在途工作（linux 未合 main、windows 未提交加固/PR #2）造成地基漂移 | 中 | P4/P5 准入条件：先收敛各自 PR 栈 |
| R6 | 现有身份面缺口（速率限制缺失、撤销死代码面）被通道放大（长驻 TCP 面 DoS/滥管） | 中 | P1 前置修复为硬依赖；通道上线前挑战配额与 disable 路径必须存在 |
| R7 | 单节点撤销边界被误读为全局 SLA | 中 | 文档/部署说明如实声明；V2.0 多节点同步前不承诺 5 秒 |
| R8 | Windows 密钥存储 DPAPI 作用域选择（CurrentUser vs LocalMachine）与还原场景 | 中 | Preview 用 CurrentUser（运行身份绑定）；备份/迁移走管理员流程文档；V2.0 再评估机器级 |
| R9 | 会话时长上限（12h）对长任务的语义影响（重握手瞬断） | 低 | 派发实现时明确重握手期间 in-flight 语义；Preview 仅心跳/控制面影响极小 |
| R10 | 审计写放大（每握手事件） | 低 | 失败类聚合、成功握手不逐帧审计；沿用"高频流量不入审计"红线 |
| R11 | 本评审与 PR #20 的文档关系（四份 Draft 文档先于本次评审） | 低 | 本评审吸收其 §16/§17 决策；PR #20 后续 rebase/处置由 owner 决定，本评审不改动该 PR |

---

## 9. 15 条安全验收底线映射（任务书 §五）

| # | 底线 | 机制 | 验证 |
|---|---|---|---|
| 1 | 未注册 Runner 无法建立业务会话 | 握手查 per-Runner 密钥注册表 + Runner 注册状态，fail-closed | §7 未知公钥 |
| 2 | 未授权 Runner 无法冒充已注册 Runner | IK 静态互知 + Runner Ed25519 每握手签名 | §7 错误签名/MITM |
| 3 | Runner 无法接受伪造 SEM 身份 | pinned per-Runner SEM 双公钥（bundle 签名链到 D-04 根）+ SEM 每握手 Ed25519 签名 | §7 MITM |
| 4 | 替换 SEM 公钥 → Runner 拒连 | pin 与绑定语句不匹配即握手失败；无网络侧更新 pin 的路径 | §7 错误身份绑定 |
| 5 | 替换 Runner 公钥 → SEM 拒连 | 注册表指纹比对 + Ed25519 验签失败即拒 | 同上 |
| 6 | 网络监听者读不到任务内容 | 全帧 AEAD（ChaCha20Poly1305）；握手前无任何业务字节 | §7 正常握手+捕获测试 |
| 7 | 重放旧业务消息不产生重复执行 | 方向 nonce 严格递增 + 重连全新密钥使旧帧不可解 + 既有 dedup/fencing 回归 | §7 重放+ownership |
| 8 | 会话密钥不持久化 | 仅内存；进程重启即弃 | 代码评审+泄漏扫描 |
| 9 | 私钥不进日志/API/业务表 | 存储面隔离（文件/DPAPI）+ 日志红线 + 扫描 CI | §7 泄漏扫描 |
| 10 | 认证/校验失败 fail-closed | 无降级分支；错误即关闭+审计；`disabled` 默认态 | §7 非法帧/负向全套 |
| 11 | 禁用 Runner 不能建立新会话 | disable 落库后握手即拒 | §7 撤销 |
| 12 | 重连不能绕过认证 | 无 resumption；一律全新握手 | §7 断线重连 |
| 13 | 重连不致重复执行 | Runner DeliveryId dedup + SEM execution_id 幂等/binding_epoch（回归） | §7 ownership |
| 14 | 双平台同协议互操作 | 同一 wire spec + 同一向量集 + 双端互操作集成 | §7 双互操作 |
| 15 | 无自动明文降级路径 | 协议无明文模式；配置态 fail-closed；负向测试断言无回退分支 | §7 全负向 |

---

## 10. 最终结论

**READY_FOR_DESIGN_APPROVAL**（附 §0 四项显式前提）。

- 本评审**未**宣布协议冻结（wire freeze 是 P2 + 独立评审之后的独立事件）、**未**授权任何实施（P0 批准后另行决定）、**未**修改运行时代码/迁移/部署配置/既有协议 DTO、**未**改动 AGENTS.md/plan.md/D-04/PR #20。
- 若 owner 否决 §3 选型（要求 TLS 路线）或否决 §3.4 备选的仓库内实现路线，本评审改判 **CHANGES_REQUIRED** 并按 §3.3 回选条件重开。
- 若 owner 维持规则 2 现文不做修订，则通道不得进入 V1.0 Preview 实施队列，本设计保持「已评审、待路线图修订」状态。
