-- 0014 — reason_code 闭集扩容：download_failed @ download（DEV-TASK-135 修复轮 F-1②）
--
-- 评审 DEV-REVIEW-142（blob c0b1ca52）F-1（MAJOR）：协议 §5.4 闭集当前无
-- download 相位失败码，Runner 此前把 download 失败误标 hash_mismatch@download
-- ——注册表配对违规，终态结果无法发送。本迁移为 **provisional 实现级增量**：
-- SEM + window-runner + linux-runner 三端同一修复分支集中注册、同发；协议
-- 增量提案（reason_code 注册表新增 `download_failed` @ download，minor 演进，
-- 仅 harness_install）随分支注记 docs/install-channel-fix-round-notes.md
-- 呈报 Owner。协议记录（Idevance/dev-ai-om protocol/IVP-SEM-RUNNER-INSTALL-001.md
-- Approved 0.2.0）零改动；Owner 批准协议修订前，本值不得视作协议已批准语义。
--
-- hash_mismatch 保持 verify 专属（「下载成功但校验不符」唯一入口）；path_
-- outside_root 保持 download/verify 越界拒绝语义，语义零变更。

ALTER TABLE runner_install_command
    DROP CONSTRAINT runner_install_command_reason_code_check;
ALTER TABLE runner_install_command
    ADD CONSTRAINT runner_install_command_reason_code_check CHECK (reason_code IN
        ('hash_mismatch', 'path_outside_root', 'download_failed',
         'credential_unavailable', 'install_failed', 'configure_failed',
         'validate_failed', 'harness_not_detected', 'no_guidance_channel',
         'template_hash_mismatch', 'guidance_not_completed',
         'ticket_redeem_failed'));

ALTER TABLE runner_install_result
    DROP CONSTRAINT runner_install_result_reason_code_check;
ALTER TABLE runner_install_result
    ADD CONSTRAINT runner_install_result_reason_code_check CHECK (reason_code IN
        ('hash_mismatch', 'path_outside_root', 'download_failed',
         'credential_unavailable', 'install_failed', 'configure_failed',
         'validate_failed', 'harness_not_detected', 'no_guidance_channel',
         'template_hash_mismatch', 'guidance_not_completed',
         'ticket_redeem_failed'));
