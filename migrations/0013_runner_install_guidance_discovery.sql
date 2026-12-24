-- 0013: Runner Install Channel 0.2.0 增量（IVP-SEM-RUNNER-INSTALL-001
-- Approved 0.2.0 —— command_kind 增 harness_guidance / harness_discovery +
-- discovery 端点 + 模板库 + setup_ticket 签发/兑换）。
-- 不改动 0001–0012 的既有语义；本迁移只做纯增量与闭集扩容：
-- - runner_install_command 扩容三类 kind（kind × 字段族互斥形状进 CHECK）；
-- - phase / reason_code 闭集按协议 §5.4 0.2.0 扩容；
-- - 新表：模板库（单源/版本化/sha256）、setup_ticket、discovery 事实账；
-- - setup_ticket 值零落库（只落 sha256 + 密文 blob 交付用），兑换即吊销；
-- - 审计账 action 闭集扩容（guidance 铸造审计链 / ticket 生命周期）。

-- 1) command_kind 闭集扩容 -------------------------------------------------
ALTER TABLE runner_install_command
    DROP CONSTRAINT runner_install_command_command_kind_check;
ALTER TABLE runner_install_command
    ADD CONSTRAINT runner_install_command_command_kind_check
    CHECK (command_kind IN ('harness_install', 'harness_guidance', 'harness_discovery'));

-- 2) guidance 命令字段（协议 §5.7；先加列再收 kind 形状约束）----------------
ALTER TABLE runner_install_command
    ADD COLUMN template_id TEXT,
    ADD COLUMN template_version TEXT,
    ADD COLUMN template_sha256 TEXT CHECK (template_sha256 IS NULL OR template_sha256 ~ '^[0-9a-f]{64}$'),
    ADD COLUMN template_body TEXT CHECK (template_body IS NULL OR octet_length(template_body) <= 32768),
    ADD COLUMN platform_base_url TEXT,
    ADD COLUMN guidance_server_name TEXT CHECK (guidance_server_name IS NULL OR char_length(guidance_server_name) BETWEEN 1 AND 128),
    ADD COLUMN ticket_id UUID,
    ADD COLUMN ticket_blob BYTEA,
    ADD COLUMN ticket_sha256 TEXT CHECK (ticket_sha256 IS NULL OR ticket_sha256 ~ '^[0-9a-f]{64}$');

-- 3) install 专属字段族放宽为可空（kind 形状互斥由 ck_install_kind_shape 收口）
ALTER TABLE runner_install_command
    ALTER COLUMN artifact_id DROP NOT NULL,
    ALTER COLUMN artifact_version DROP NOT NULL,
    ALTER COLUMN download_url DROP NOT NULL,
    ALTER COLUMN sha256 DROP NOT NULL,
    ALTER COLUMN size_bytes DROP NOT NULL,
    ALTER COLUMN install_dir DROP NOT NULL,
    ALTER COLUMN config_path DROP NOT NULL,
    ALTER COLUMN mcp_server_name DROP NOT NULL,
    ALTER COLUMN mcp_url DROP NOT NULL,
    ALTER COLUMN mcp_header_name DROP NOT NULL,
    ALTER COLUMN mcp_transport DROP NOT NULL,
    ALTER COLUMN credential_kind DROP NOT NULL,
    ALTER COLUMN credential_key_id DROP NOT NULL,
    ALTER COLUMN credential_fingerprint DROP NOT NULL,
    ALTER COLUMN credential_value_length DROP NOT NULL,
    ALTER COLUMN validate_args DROP NOT NULL,
    ALTER COLUMN validate_expect_exit_code DROP NOT NULL;

-- kind × 字段族互斥（§5.1 / §5.7 / §5.8 字段封闭清单的数据库层投影）。
ALTER TABLE runner_install_command
    ADD CONSTRAINT ck_install_kind_shape CHECK (
        (command_kind = 'harness_install'
            AND artifact_id IS NOT NULL AND artifact_version IS NOT NULL
            AND download_url IS NOT NULL AND sha256 IS NOT NULL AND size_bytes IS NOT NULL
            AND install_dir IS NOT NULL AND config_path IS NOT NULL
            AND mcp_server_name IS NOT NULL AND mcp_url IS NOT NULL
            AND mcp_header_name IS NOT NULL AND mcp_transport IS NOT NULL
            AND credential_kind IS NOT NULL AND validate_args IS NOT NULL
            AND validate_expect_exit_code IS NOT NULL
            AND template_id IS NULL AND template_body IS NULL AND ticket_blob IS NULL)
        OR (command_kind = 'harness_guidance'
            AND artifact_id IS NULL AND artifact_version IS NULL
            AND download_url IS NULL AND sha256 IS NULL AND size_bytes IS NULL
            AND install_dir IS NULL AND config_path IS NULL
            AND mcp_server_name IS NULL AND mcp_url IS NULL
            AND mcp_header_name IS NULL AND mcp_transport IS NULL
            AND credential_kind IS NULL AND validate_args IS NULL
            AND validate_expect_exit_code IS NULL
            AND template_id IS NOT NULL AND template_version IS NOT NULL
            AND template_sha256 IS NOT NULL AND template_body IS NOT NULL
            AND platform_base_url IS NOT NULL AND guidance_server_name IS NOT NULL
            AND ticket_id IS NOT NULL AND ticket_blob IS NOT NULL
            AND ticket_sha256 IS NOT NULL)
        OR (command_kind = 'harness_discovery'
            AND artifact_id IS NULL AND artifact_version IS NULL
            AND download_url IS NULL AND sha256 IS NULL AND size_bytes IS NULL
            AND install_dir IS NULL AND config_path IS NULL
            AND mcp_server_name IS NULL AND mcp_url IS NULL
            AND mcp_header_name IS NULL AND mcp_transport IS NULL
            AND credential_kind IS NULL AND validate_args IS NULL
            AND validate_expect_exit_code IS NULL
            AND template_id IS NULL AND template_body IS NULL AND ticket_blob IS NULL)
    );

-- 4) phase 闭集扩容（progress / result / failed_phase）---------------------
ALTER TABLE runner_install_command
    DROP CONSTRAINT runner_install_command_failed_phase_check;
ALTER TABLE runner_install_command
    ADD CONSTRAINT runner_install_command_failed_phase_check CHECK (failed_phase IN
        ('download', 'verify', 'install', 'configure', 'validate',
         'probe', 'dispatch', 'guide'));

ALTER TABLE runner_install_command
    DROP CONSTRAINT runner_install_command_reason_code_check;
ALTER TABLE runner_install_command
    ADD CONSTRAINT runner_install_command_reason_code_check CHECK (reason_code IN
        ('hash_mismatch', 'path_outside_root', 'credential_unavailable',
         'install_failed', 'configure_failed', 'validate_failed',
         'harness_not_detected', 'no_guidance_channel', 'template_hash_mismatch',
         'guidance_not_completed', 'ticket_redeem_failed'));

ALTER TABLE runner_install_progress
    DROP CONSTRAINT runner_install_progress_phase_check;
ALTER TABLE runner_install_progress
    ADD CONSTRAINT runner_install_progress_phase_check CHECK (phase IN
        ('download', 'verify', 'install', 'configure', 'validate',
         'probe', 'dispatch', 'guide'));

ALTER TABLE runner_install_result
    DROP CONSTRAINT runner_install_result_phase_check;
ALTER TABLE runner_install_result
    ADD CONSTRAINT runner_install_result_phase_check CHECK (phase IN
        ('download', 'verify', 'install', 'configure', 'validate',
         'probe', 'dispatch', 'guide'));

ALTER TABLE runner_install_result
    DROP CONSTRAINT runner_install_result_reason_code_check;
ALTER TABLE runner_install_result
    ADD CONSTRAINT runner_install_result_reason_code_check CHECK (reason_code IN
        ('hash_mismatch', 'path_outside_root', 'credential_unavailable',
         'install_failed', 'configure_failed', 'validate_failed',
         'harness_not_detected', 'no_guidance_channel', 'template_hash_mismatch',
         'guidance_not_completed', 'ticket_redeem_failed'));

-- 5) 审计 action 闭集扩容（guidance 铸造审计链五字段 §5.7 / ticket 生命周期）-
ALTER TABLE runner_install_audit
    DROP CONSTRAINT runner_install_audit_action_check;
ALTER TABLE runner_install_audit
    ADD CONSTRAINT runner_install_audit_action_check CHECK (action IN
        ('command.minted', 'command.offered', 'credential.delivered',
         'command.receipt_accepted', 'command.progress', 'command.succeeded',
         'command.failed', 'command.retracted',
         'guidance.minted', 'discovery.command.minted',
         'ticket.minted', 'ticket.redeemed', 'discovery.command.mapped'));

-- 6) 引导提示词模板库（协议 §5.7 template_body 权威单源：唯一持有者 = SEM）--
CREATE TABLE runner_guidance_template (
    template_id TEXT NOT NULL,
    version TEXT NOT NULL,
    body TEXT NOT NULL CHECK (octet_length(body) <= 32768),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (template_id, version)
);
-- 版本化不可变（改文 = 新版本）：无 UPDATE/DELETE 路径，应用层只 INSERT。

-- 7) setup_ticket（一次性 / 15min TTL / 绑定 / 兑换即吊销；§7.2 认证面）-----
CREATE TABLE runner_setup_ticket (
    ticket_id UUID PRIMARY KEY,
    ticket_sha256 TEXT NOT NULL UNIQUE CHECK (ticket_sha256 ~ '^[0-9a-f]{64}$'),
    value_length INT NOT NULL CHECK (value_length > 0),
    runner_id UUID NOT NULL REFERENCES runner(runner_id),
    computer_id UUID NOT NULL,
    harness_profile TEXT NOT NULL,
    command_id UUID,
    -- 兑换载荷：MCP 注册信息 + cpk_ 凭据密文（OC-138-4 批准偏差①的存储侧；
    -- 明文永不落库，兑换响应体不落日志/审计）。
    server_name TEXT NOT NULL CHECK (char_length(server_name) BETWEEN 1 AND 128),
    url TEXT NOT NULL,
    header_name TEXT NOT NULL CHECK (header_name ~ '^[A-Za-z0-9-]{1,64}$'),
    transport TEXT NOT NULL CHECK (transport IN ('http', 'sse')),
    credential_blob BYTEA NOT NULL,
    credential_key_id TEXT NOT NULL,
    credential_fingerprint TEXT NOT NULL CHECK (char_length(credential_fingerprint) <= 16),
    expires_at TIMESTAMPTZ NOT NULL,
    redeemed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_setup_ticket_redeemed_shape CHECK (
        redeemed_at IS NULL OR redeemed_at >= created_at
    )
);
CREATE INDEX idx_setup_ticket_command ON runner_setup_ticket(command_id);

-- 8) discovery 事实账（协议 §5.9：append-only；discovery_id 幂等锚）---------
CREATE TABLE runner_discovery_report (
    discovery_id UUID PRIMARY KEY,
    runner_id UUID NOT NULL REFERENCES runner(runner_id),
    trigger_kind TEXT NOT NULL CHECK (trigger_kind IN
        ('enroll_first_check', 'startup_first_check', 'command', 'manual_retry')),
    command_id UUID REFERENCES runner_install_command(command_id),
    sampled_at TIMESTAMPTZ NOT NULL,
    tools JSONB NOT NULL,
    detail TEXT CHECK (detail IS NULL OR char_length(detail) <= 256),
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_discovery_command_trigger CHECK (
        (trigger_kind = 'command' AND command_id IS NOT NULL)
        OR (trigger_kind != 'command' AND command_id IS NULL)
    )
);
CREATE INDEX idx_discovery_runner ON runner_discovery_report(runner_id, received_at);

-- 9) 运行时角色边界（0005 要求全部业务表恰 S/I/U/D）-------------------------
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_command TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_guidance_template TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_setup_ticket TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_discovery_report TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_progress TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_result TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_audit TO sem_app;
