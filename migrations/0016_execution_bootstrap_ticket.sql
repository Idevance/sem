-- 0016: DEV-TASK-154 WP-B — execution bootstrap 接受面 + 执行路径 setup_ticket。
-- （评审 C-2 整改：145 线 0015_computer_deleted_audit_action 已部署，本迁移重编号 0015→0016；两迁移零表交集。）
-- 契约：IVP-SEM-PLATFORM-001 0.3 §3.1/§3A-2（blob 67c5081c）+ DEV-决策-027
-- D27-2/D27-3/D27-10。完全 additive：全部新列可空，NULL = 无 bootstrap 的
-- legacy execution（提交/分配/claim/redeem/上报行为逐字节不变）。

-- 1) execution 行携带 bootstrap 声明性字段 + vault 加密凭据。凭据值只以
--    AES-256-GCM 密文落库（TB-013：明文永不落库/日志/审计，审计只记指纹）。
--    bootstrap 六列同在或同缺（bootstrap 与 credential 成对在场——票签发的
--    凭据来源约束）。
ALTER TABLE execution
    ADD COLUMN bootstrap_instruction_profile TEXT,
    ADD COLUMN bootstrap_launch_metadata JSONB,
    ADD COLUMN bootstrap_mcp_registration JSONB,
    ADD COLUMN credential_blob BYTEA,
    ADD COLUMN credential_key_id TEXT,
    ADD COLUMN credential_fingerprint TEXT
        CHECK (char_length(credential_fingerprint) <= 16),
    ADD CONSTRAINT ck_execution_bootstrap_shape CHECK (
        (bootstrap_instruction_profile IS NULL
         AND bootstrap_launch_metadata IS NULL
         AND bootstrap_mcp_registration IS NULL
         AND credential_blob IS NULL
         AND credential_key_id IS NULL
         AND credential_fingerprint IS NULL)
        OR (bootstrap_instruction_profile IS NOT NULL
            AND bootstrap_launch_metadata IS NOT NULL
            AND bootstrap_mcp_registration IS NOT NULL
            AND credential_blob IS NOT NULL
            AND credential_key_id IS NOT NULL
            AND credential_fingerprint IS NOT NULL));

-- 2) runner_setup_ticket 增执行路径绑定维度（D27-10：绑定维度 =
--    (runner, execution)）。约束仅禁双非空（命令票与执行票互斥）：command_id
--    自 0013 起即可空——裸票行（双 NULL）是既有许可形态，不得 retroactively
--    收紧（评审整改轮发现 ck_setup_ticket_binding_shape 初版过严，致 145
--    computer_admin FK 图谱测试的裸票行 23514 失败，已放宽为互斥禁令）。
--    执行路径票铸造恒写 execution_id、安装路径铸造恒写 command_id；
--    绑定形状的应用级纪律由两个铸造函数保证。
ALTER TABLE runner_setup_ticket ADD COLUMN execution_id UUID;
ALTER TABLE runner_setup_ticket ADD CONSTRAINT ck_setup_ticket_binding_shape
    CHECK (NOT (command_id IS NOT NULL AND execution_id IS NOT NULL));
CREATE INDEX idx_setup_ticket_execution
    ON runner_setup_ticket(execution_id) WHERE execution_id IS NOT NULL;

-- 3) 审计账容纳执行路径票生命周期：action 闭集已含 ticket.minted /
--    ticket.redeemed（0013 扩容，复用）；command_id 放宽为可空（执行路径
--    票无安装命令；runner_id 恒非空，绑定对象由 detail.execution_id 承载）。
ALTER TABLE runner_install_audit ALTER COLUMN command_id DROP NOT NULL;
