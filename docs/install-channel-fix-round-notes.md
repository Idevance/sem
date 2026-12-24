# Install Channel 修复轮注记 — DEV-REVIEW-142 F-1…F-7 处置（sem）

- 日期：`2026-12-24`
- 分支：`feat/install-channel`（DEV-TASK-135 修复轮续提交；PR #44 随分支更新）
- 评审输入：`Idevance/dev-ai-om` `result/DEV-TASK-135/DEV-REVIEW-142-实现独立评审-2026-12-24.md`（blob `c0b1ca52`）
- 协议基准：`protocol/IVP-SEM-RUNNER-INSTALL-001.md` **Approved 0.2.0**——本修复轮**零改动协议记录**；本文件为随分支交付的注记，不构成协议文本。

## 1. 协议增量提案注记（F-1②，呈报 Owner；批准前为 provisional）

**提案：`reason_code` 注册表新增 `download_failed` @ `download`（仅 `harness_install` kind），minor 演进，三端同发。**

- 背景：协议 §5.4 reason_code 闭集当前没有 download 相位失败码（`hash_mismatch` 仅配 `verify`；`path_outside_root` 是越界拒绝语义，不是下载失败语义）。Runner 实现此前把 download 失败误标 `hash_mismatch`@download——注册表配对违规（评审 F-1，MAJOR：linux 端 panic、window 端终态结果永远无法发送）。
- 提案内容：注册表新增一行 `download_failed | download | 下载相位失败（网络/URL 守卫/下载事务失败）；hash_mismatch 仍为 verify 专属（「下载成功但校验不符」唯一入口）`。属 §10 演进规则下的 minor 演进（新增值，不改既有值语义）；`harness_discovery` 不可 failed 语义不受影响。
- 本轮实现形态（**provisional，待 Owner 批准协议修订后转为正式**）：
  - sem：`InstallReasonCode::DownloadFailed`（serde 值 `download_failed`，`allows_phase = download`，`allows_kind = harness_install`）——**单一注册点**；迁移 `0014_runner_install_download_failed_reason.sql` 扩容 `runner_install_command` / `runner_install_result` 的 reason_code DB CHECK；`docs/protocol/` OpenAPI/JSON Schema 枚举同步（description 标注 provisional）。
  - window-runner：`SemInstallReasonCodes.DownloadFailed` 集中注册（同分支同发）。
  - linux-runner：`REASON_DOWNLOAD_FAILED` 集中注册（同分支同发）。
  - 三端注册点各自集中一处；三端测试断言配对闭集含 `download_failed`@download 且仅 `harness_install`，且 `hash_mismatch`@download 在三端一致拒绝。
- **协议记录本身未被本修复轮修改**；控制会话汇总本提案呈 Owner。批准前，该码在协议口径下是「实现级临时注册」，三端线路行为一致（Runner 发送 ⇔ SEM 接受 ⇔ DB CHECK 放行），不产生单端漂移。

## 2. 本仓逐项处置对照（F-1…F-7 → 修订位置）

| # | 处置 | 位置 |
|---|---|---|
| F-1① | （Runner 侧缺陷）SEM 无对应缺陷面；本轮为三端 provisional 注册提供 results 接受侧：新契约测试 `download_failed_reason_is_registered_for_install_results` 断言 download 失败终态正常受理落库、误配对 hash_mismatch@download 仍 400 拒绝 | `crates/sem-infrastructure/tests/runner_install_channel.rs` |
| F-1② | `InstallReasonCode::DownloadFailed` provisional 注册（单一注册点）+ DB CHECK 扩容迁移 + OpenAPI/JSON Schema 枚举同步 | `crates/sem-protocol/src/runner_install.rs`、`migrations/0014_runner_install_download_failed_reason.sql`、`docs/protocol/openapi/runner-install-channel-v1.yaml`、`docs/protocol/json-schema/runner-install-channel-v1.schema.yaml` |
| F-1③ | 见上 `download_failed_reason_is_registered_for_install_results`（受理 + 落库字段核对 + 误配对拒绝双断言） | 同上 |
| F-3 | results 接受面放宽**显式登记为偏差**（恢复路径语义 + 不放宽任何校验 + 收紧路径说明），写入实现定案登记 §5 | `docs/architecture/runner-install-channel-v1-implementation-decisions.md` |
| F-4/F-5/F-6/F-7① | Runner 侧事项，本仓无对应面 | — |
| F-7② | `validate_guidance_shape` 与铸造自检对称：产物 body 出现任何残留 `{{`/`}}` 即拒绝（模板源层 `register_guidance_template` 仍按封闭词表校验——模板合法含占位符，命令产物必须是替换后全文） | `crates/sem-protocol/src/runner_install.rs` `validate_guidance_shape`；协议单测 `reason_code_phase_pairs` 扩容断言 |

## 3. 边界声明

- 不动 `main`/合并（PR #44 由分支续推自动更新，不做任何合并/PR 操作）；不动 DATA-001/IDENTITY-001/OPS-001/INSTALL-001 协议记录（dev-ai-om 登记仓只读）；不动 enrollment/身份；OPS-001 0.4.0 零实现红线保持（无 ops 端点新增）。
- 测试全部使用合成凭据值（`it-secret-value-0f31a9` 等 fixture）；redaction 三面扫描断言保持通过。
- `download_failed` 为 provisional 实现级注册：Owner 批准协议修订前不视作协议 0.2.0 已批准语义；批准后由控制会话按协议演进流程落协议文本。
