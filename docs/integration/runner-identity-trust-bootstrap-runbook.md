# Runner Identity V1 — SEM Service Identity Key 信任锚 Runbook

状态：**操作手册。代码部分已实现并有自动化测试；轮换流程为设计，未实现。**
本文不是安全评审结论，也不是生产批准。

- 对应 finding：IR-03 / RIV1-P1-05（服务身份密钥的 bootstrap、分发与轮换）。
- 规范来源：协议文档 §3.2「Trusting the SEM Service Identity Key」
  （`docs/protocol/RUNNER-IDENTITY-HTTP-PROTOCOL-V1-DRAFT.md`，位于 PR #11 分支）。
- 传输安全（HTTPS / TLS / 前置 TLS Ingress）的实现已延期至 SEM 2.0 之后
  （`AGENTS.md` 规则 2）；本文只覆盖**身份层信任锚**，不涉及传输机密性。

## 0. 信任模型速览

| 密钥 | 属主 | 用途 | 载体 |
|---|---|---|---|
| SEM Service Identity Key | SEM | 签发 challenge 信封、签发身份 assertion | 文件（`SEM_SERVICE_KEY_PATH`） |
| SEM D-04 响应签名密钥 | SEM | Platform↔SEM HTTP 响应签名 | env `SEM_SIGNING_KEY_B64` |
| Runner Identity Key | Runner 主机 | proof-of-possession | Runner 本机，永不离开主机 |

三者互不复用。Service Identity Key 与 TLS 证书也无关：TLS 认证网络端点，
Service Identity Key 认证 SEM 签发的协议消息。

- `key_id`：`sem-identity-<公钥前 4 字节 hex>`，**只是便于阅读的标签**（32 bit，
  不是安全标识符）。换一把密钥，`key_id` 必然变化。
- `public_key_sha256`：对 32 字节**原始公钥字节**求 SHA-256（小写 hex）。
  这是核对信任锚用的标识。注意不是对 base64 文本求哈希。

### 已实现 / 仅设计

| 能力 | 状态 |
|---|---|
| 首次启动生成并持久化；之后加载同一身份 | 已实现，有测试 |
| 已有文件损坏 / 公私钥不配对 / 权限不安全 → fail-closed，不重写 | 已实现，有测试 |
| Unix：创建即 0600、拒绝符号链接、父目录不可组/他人写 | 已实现，有测试 |
| Windows：运行时校验密钥文件 ACL | **未实现**（部署前置条件，见 §D） |
| `sem-server admin identity service-key show`（导出公钥 / 指纹） | 已实现，有单元与进程级集成测试 |
| `sem-server admin identity service-key generate --out <path>`（轮换第一步） | 已实现，有测试 |
| `SEM_SERVICE_KEY_MUST_EXIST=true`（文件缺失即 fail-closed） | 已实现，有测试 |
| 客户端信任集（同时接受新旧两把公钥） | **设计**（Runner 仓库实现） |
| 服务端多密钥 / 重叠期 / 撤销列表 | **设计**（V1 不需要，见 §C） |
| 经认证的带外分发自动化 | **设计**（V1 靠人工 + 配置管理） |

## A. 首次部署

### A1. 生成 Service Identity Key

两种方式，推荐显式生成（身份在服务第一次启动之前就已确定）：

```bash
# 推荐：显式生成到目标路径，然后以"必须已存在"启动。
mkdir -p -m 0755 /var/lib/sem
sem-server admin identity service-key generate --out /var/lib/sem/sem-service-key.json
# 文件由工具以 0600 创建；父目录必须不可被 group/other 写入，否则生成失败（fail-closed）。
```

```bash
# 备选：默认行为——服务首次启动时若文件不存在则生成。
# 仅适合首次部署；之后必须切换到 SEM_SERVICE_KEY_MUST_EXIST=true（见 §B）。
SEM_SERVICE_KEY_PATH=/var/lib/sem/sem-service-key.json sem-server serve
```

`generate` 对已存在的路径会**拒绝**且不改动既有文件——它永远不会覆盖当前身份。

### A2. 管理员通过本地可信管理路径读取公钥

"本地可信管理路径"指：在 SEM 主机上、以有权读取密钥文件的账户执行**本地 CLI**。
没有远程导出 API，没有任何 HTTP 端点会返回公钥。

```bash
sem-server admin identity service-key show --service-key-path /var/lib/sem/sem-service-key.json
```

输出（只含公钥材料，私钥永不输出）：

```text
SEM service identity key (existing trust anchor)
key_id:            sem-identity-1a2b3c4d
public_key:        qLOjAUKnuTCGyLp8X6MHQksLKoUqyseKuferQOnMb3o=
public_key_sha256: <64 hex chars>
created_at:        2026-12-04T00:00:00+00:00
```

自动化场景用 `--format json`，得到恰好四个字段的对象：
`key_id`、`public_key`、`public_key_sha256`、`created_at`。

### A3. 输出三项并独立复算指纹

| 字段 | 含义 |
|---|---|
| `key_id` | 标签，用于快速识别与日志检索 |
| `public_key` | 32 字节 Ed25519 公钥，标准 base64 |
| `public_key_sha256` | SHA-256(原始公钥字节)，信任锚的核对标识 |

独立复算（不经 SEM 工具），结果必须与 `public_key_sha256` 逐字符相同。
下例对占位公钥计算，两种写法的输出都是
`25ab9c78955475d9089c9cf46891c6226e29d797d1b188acaef78ae6f9dcbea2`：

```bash
echo -n 'qLOjAUKnuTCGyLp8X6MHQksLKoUqyseKuferQOnMb3o=' | base64 -d | sha256sum
```

```powershell
$b = [Convert]::FromBase64String('qLOjAUKnuTCGyLp8X6MHQksLKoUqyseKuferQOnMb3o=')
$sha = [System.Security.Cryptography.SHA256]::Create()
([System.BitConverter]::ToString($sha.ComputeHash($b))).Replace('-','').ToLower()
```

把这三项（连同 SEM 的 canonical authority）登记到配置管理记录中，作为后续重新部署的比对基准。

### A4. 通过独立可信渠道分发

- 渠道必须与 Runner → SEM 的协议连接**无关**：配置管理系统、受控安装包、
  或带外人工核对指纹。
- **禁止 TOFU**：不得在客户端首次连接时信任服务端返回的公钥。
- **禁止**经 Runner HTTP 响应、日志或工单正文分发公钥并据此 pin。
  协议响应里的 `sem_service.key_id` / `signature` 只用于**验证**已 pin 的锚，
  不是锚的来源。

### A5. Linux Runner 本地 pin

Runner 仓库的实现要求（语义必须满足，具体产品配置名以 Runner 仓库为准）：

1. 本地保存期望的 `key_id` 与公钥（或其 SHA-256 指纹）。启动时若两者并存，
   必须校验指纹与公钥一致，不一致即拒绝启动。
2. pin 材料只对 Runner 服务账户可读（mode `0600` 或等效的 OS 凭据库）。
3. 验证顺序（任何一步失败都硬失败，没有"跳过校验"开关）：
   1. challenge 响应的 `sem_service.key_id` 必须等于 pin 的 `key_id`（或在信任集内）；
   2. 用 pin 的公钥验证 `SEM-RUNNER-ASSERTION-V1\n || JCS(challenge_envelope_transcript)`；
   3. 用响应 envelope 与本地配置的 authority 独立重建 base transcript，
      与 `canonical_transcript` 逐字节比对；
   4. 全部通过后才用 Runner 私钥对 proof transcript 签名。
4. 身份 assertion 的验签同样只用 pin 的公钥。

### A6. Windows Desktop Agent 本地 pin

语义与 A5 相同。额外要求：

- pin 材料存放在仅服务账户 / 当前用户可读的位置（DPAPI 或受限 ACL），
  不得与其他普通设置放在同一个可读的明文 JSON 里。
- 不得提供"信任首次看到的密钥"或"忽略服务身份校验"的设置项。

### A7. 客户端先验证 SEM 身份，再允许后续认证

"后续认证"指 Runner 用自己的私钥签名 proof。A5 第 3 步的顺序保证了
Runner 在确认对端持有 pin 的 Service Identity Key 之前，不会交出任何
proof-of-possession。未知 `key_id`、无效签名、unexpected 的服务身份变化
一律硬失败并上报。

## B. 服务重新部署

### B1. 恢复原有密钥

1. 从备份恢复密钥文件到 `SEM_SERVICE_KEY_PATH`（备份应为加密备份）。
2. 修正权限：文件 `0600`、普通文件（非符号链接）、父目录不可被 group/other 写入。
   Windows 上同时满足 §D 的 ACL 要求。
3. 核对指纹：

   ```bash
   sem-server admin identity service-key show --service-key-path <path>
   ```

   `public_key_sha256` 必须与 A3 登记的值一致。
4. 以"必须已存在"启动：

   ```bash
   SEM_SERVICE_KEY_PATH=<path> SEM_SERVICE_KEY_MUST_EXIST=true sem-server serve
   ```

   启动日志会打印 `key_id` 与 `public_key_sha256`，再与登记值核对一次。

### B2. 密钥丢失时如何处理

- **没有"找回"**：私钥只存在于该文件。丢失后唯一的出路是信任锚轮换（§C），
  并且在轮换完成前，所有已 pin 的 Runner 都会拒绝 SEM 的新身份（fail-closed，
  这是预期行为）。
- **不得**把 `SEM_SERVICE_KEY_MUST_EXIST` 关掉来"修好"启动：那会静默生成
  一个**新的** SEM 身份；如果随后不加分辩地把它重新 pin 到所有 Runner，
  等于无提示地替换了信任根。

### B3. 为什么不能无提示重新生成身份

Service Identity Key 是 Runner 信任域的根。任何能触达密钥路径的人
（配置错误、卷未挂载、误删）如果能触发"自动生成一把新的"，就可以让
SEM 以一个无人授权的身份签发 challenge 与 assertion。因此：

- 默认的"文件不存在则生成"**只用于首次部署**；
- 重新部署与生产启动必须设置 `SEM_SERVICE_KEY_MUST_EXIST=true`：
  文件不存在即启动失败，错误信息明确指向"从备份恢复，不要重新生成"；
- 已存在的文件损坏 / 公私钥不配对 / 权限不安全，在两种模式下都 fail-closed，
  工具不会重写或 chmod。

### B4. 如何避免误把新密钥当成原有服务身份

| 手段 | 作用 |
|---|---|
| `public_key_sha256` 与登记值比对 | 决定性判据：指纹不同就是不同的身份 |
| `key_id` 随公钥变化 | 肉眼即可发现"身份变了" |
| 启动日志打印 `key_id` + 指纹 | 部署流水线可断言 |
| `SEM_SERVICE_KEY_MUST_EXIST=true` | 从源头阻止静默生成 |
| `created_at` | 辅助线索（可被伪造，不作为判据） |

## C. 服务身份密钥轮换

### C1. 现状结论：没有真正的轮换机制

- 服务端只有一把签名钥（单文件）；`key_id` 随密钥变化。
- 协议要求客户端"拒绝未知 `key_id`"——所以换钥会让只 pin 了旧钥的客户端
  全部硬失败。
- 服务端没有多密钥并存、没有重叠期、没有撤销列表、没有带外分发自动化。

因此**轮换目前只能作为下面这套运维流程执行，且依赖 Runner 客户端实现
"信任集"**。以下各阶段均标注了实现状态。

### C2. 双信任锚过渡流程（设计）

记当前密钥为 K1，新密钥为 K2。

| 阶段 | 动作 | 状态 |
|---|---|---|
| 0 准备 | `sem-server admin identity service-key generate --out <staged-path>` 生成 K2；用 `show --service-key-path <staged-path>` 取 K2 的公钥与指纹。K2 **尚未生效** | 已实现（工具） |
| 1 建立新信任 | K2 的公钥 + 指纹经独立可信渠道下发到**全部** Runner；Runner 把信任集更新为 {K1, K2}。必须在切换前完成并核对覆盖率 | 设计（依赖 Runner 客户端信任集） |
| 2 切换 | 停 SEM → 把服务指向 K2 文件（`SEM_SERVICE_KEY_PATH` + `SEM_SERVICE_KEY_MUST_EXIST=true`）→ 启动。此后 SEM 以 K2 签名，`key_id` 变化 | 已实现（单钥切换） |
| 3 确认 | 逐台确认 Runner 完成了基于 K2 的认证。SEM 侧只能看到认证成功，**无法得知客户端用哪把锚验的签**——覆盖率需要客户端侧上报或版本核对 | 设计（需要客户端配合） |
| 4 撤销旧锚 | 从所有 Runner 的信任集移除 K1；安全销毁 K1 私钥文件 | 设计 |

失败恢复：

- 阶段 2 之后 Runner 验签失败 → 在重叠期内把服务**回滚到 K1 文件**
  （K1 仍在信任集内），排查后重试；
- K1 私钥已确认泄露 → **不得回滚**：立即切换并全量下发 K2，把 K1 加入
  客户端的显式撤销名单（设计），并按安全事件流程处置。

禁止事项：

- 禁止用未经认证的 HTTP 响应分发新公钥（任何阶段）；
- 禁止"先切服务端、再通知客户端"；
- 禁止为了省事把客户端改成"接受任意 `key_id`"。

## D. Windows ACL 部署前置条件

sem-server 在 Windows 上**不在运行时校验**密钥文件 ACL（代码只对 Unix
mode 做检查）。因此 Windows 部署必须满足并自行验证：

- 密钥文件的 DACL 只授予 SEM 服务账户与批准的管理员（如需要，显式包括
  SYSTEM 与 Administrators），并**禁用继承**；
- 密钥文件所在目录同理；
- 文件是普通文件，不是符号链接 / 重解析点。

验证脚本（只读取安全描述符，不读取也不打印密钥内容）：

```powershell
.\scripts\verify-service-key-acl.ps1 -Path C:\sem\data\sem-service-key.json `
  -AllowedPrincipal 'CONTOSO\sem-svc','S-1-5-18','S-1-5-32-544'
```

没有隐式白名单：所有被允许的主体（含 SYSTEM / Administrators）都必须列出。
该脚本已在真实 Windows 上演练过 5 种情形（默认继承、仅受权主体、
加入 Everyone、显式接受继承、文件缺失），判定均符合预期；
它是**部署前置条件的验证辅助，不是运行时强制，也不是安全评审**。

## E. Linux 权限核对

Unix 上由运行时强制（创建即 0600、拒绝符号链接、父目录不可被
group/other 写入；不安全即 fail-closed，不自动 chmod）。操作员核对：

```bash
stat -c '%a %F %n' /var/lib/sem/sem-service-key.json   # 期望: 600 regular file
stat -c '%a %n' /var/lib/sem                            # 期望: 不含 group/other 写位 (如 755)
```
