-- 0012: Runner Install Channel V1（IVP-SEM-RUNNER-INSTALL-001 Approved 0.1.0）。
-- 不改动 0001–0011 的表与约束。核心不变量压进数据库层：
-- - 单槽：同 Runner 至多一条非终态安装命令（部分唯一索引，协议 §8）；
-- - 状态机 queued → offered → receipt_accepted → succeeded/failed 终态，
--   retracted 终态（协议 §5.5）；stale 是**提示位不是状态**（stale_hint_since）；
-- - 凭据密文存储（O-3 实现级定案：AES-256-GCM，SEM_INSTALL_CREDENTIAL_KEY）：
--   credential_value 明文永不落库，只落 ciphertext + key_id + fingerprint + 长度
--   （TB-013：cpk_ 值零出现于日志/审计/journal/错误/ops 读面）；
-- - reason_code 注册表闭集（协议 §5.4）。
-- 审计：runner_install_audit 追加式账本；credential.value 与任何机密值
-- 不得入 detail（应用层保证 + redaction 扫描测试锚定）。

CREATE TABLE runner_install_command (
    command_id UUID PRIMARY KEY,
    runner_id UUID NOT NULL REFERENCES runner(runner_id),
    computer_id UUID NOT NULL,
    command_kind TEXT NOT NULL CHECK (command_kind IN ('harness_install')),
    state TEXT NOT NULL CHECK (state IN
        ('queued', 'offered', 'receipt_accepted', 'retracted', 'succeeded', 'failed')),

    -- artifact（协议 §5.1；sha256 强制小写十六进制 64 位；signature 0.1.0 保留不校验）
    artifact_id TEXT NOT NULL,
    artifact_version TEXT NOT NULL,
    download_url TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
    signature TEXT,

    -- target（根目录护栏由 Runner 端双侧校验；SEM 只存权威命令）
    harness_profile TEXT NOT NULL,
    install_dir TEXT NOT NULL,
    config_path TEXT NOT NULL,

    -- mcp_registration（不含凭据值）
    mcp_server_name TEXT NOT NULL CHECK (char_length(mcp_server_name) BETWEEN 1 AND 128),
    mcp_url TEXT NOT NULL,
    mcp_header_name TEXT NOT NULL CHECK (mcp_header_name ~ '^[A-Za-z0-9-]{1,64}$'),
    mcp_transport TEXT NOT NULL CHECK (mcp_transport IN ('http', 'sse')),

    -- credential（密文存储；blob = 12B GCM nonce || ciphertext+tag）
    credential_kind TEXT NOT NULL CHECK (credential_kind IN ('cpk_api_key', 'none')),
    credential_blob BYTEA,
    credential_key_id TEXT NOT NULL,
    credential_fingerprint TEXT NOT NULL CHECK (char_length(credential_fingerprint) <= 16),
    credential_value_length INT NOT NULL CHECK (credential_value_length >= 0),

    -- validate（字段化白名单；无 shell 语义）
    validate_args JSONB NOT NULL,
    validate_expect_exit_code INT NOT NULL CHECK (validate_expect_exit_code >= 0),

    retries_command_id UUID,
    operator TEXT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    offered_at TIMESTAMPTZ,
    receipt_accepted_at TIMESTAMPTZ,
    terminal_at TIMESTAMPTZ,
    outcome TEXT CHECK (outcome IN ('succeeded', 'failed')),
    failed_phase TEXT CHECK (failed_phase IN
        ('download', 'verify', 'install', 'configure', 'validate')),
    reason_code TEXT CHECK (reason_code IN
        ('hash_mismatch', 'path_outside_root', 'credential_unavailable',
         'install_failed', 'configure_failed', 'validate_failed')),
    installed_version TEXT,

    -- stale 提示位（协议 §5.5：非终态、不阻断 receipt/progress/result）。
    stale_hint_since TIMESTAMPTZ,

    CONSTRAINT ck_install_terminal_shape CHECK (
        (state IN ('queued', 'offered', 'receipt_accepted')
            AND terminal_at IS NULL AND outcome IS NULL
            AND failed_phase IS NULL AND reason_code IS NULL AND installed_version IS NULL)
        OR (state = 'retracted' AND terminal_at IS NOT NULL AND outcome IS NULL
            AND failed_phase IS NULL AND reason_code IS NULL AND installed_version IS NULL)
        OR (state = 'succeeded' AND terminal_at IS NOT NULL AND outcome = 'succeeded'
            AND failed_phase IS NULL AND reason_code IS NULL)
        OR (state = 'failed' AND terminal_at IS NOT NULL AND outcome = 'failed'
            AND failed_phase IS NOT NULL AND reason_code IS NOT NULL)
    ),
    CONSTRAINT ck_install_failed_shape CHECK (
        state != 'failed' OR (failed_phase IS NOT NULL AND reason_code IS NOT NULL)
    ),
    -- kind=none 时 value 为空串且不得含任何机密（credential_value_length = 0）。
    CONSTRAINT ck_install_credential_none CHECK (
        credential_kind != 'none' OR
        (credential_blob IS NULL AND credential_value_length = 0
         AND credential_key_id = '' AND credential_fingerprint = '')
    ),
    -- kind=cpk_api_key 时必须存在密文。
    CONSTRAINT ck_install_credential_cpk CHECK (
        credential_kind != 'cpk_api_key' OR credential_blob IS NOT NULL
    )
);

-- 单槽（协议 §8）：同 Runner 至多一条非终态安装命令。终态（succeeded/failed/
-- retracted）释放单槽，允许新命令重入（§5.6.4 credential_unavailable 重试链）。
CREATE UNIQUE INDEX uq_install_active_per_runner
    ON runner_install_command(runner_id)
    WHERE state IN ('queued', 'offered', 'receipt_accepted');

CREATE INDEX idx_install_poll
    ON runner_install_command(runner_id, state, created_at);

-- 进度事实：append-only；progress_id 幂等锚（payload hash 比对，409 冲突）。
CREATE TABLE runner_install_progress (
    progress_id UUID PRIMARY KEY,
    command_id UUID NOT NULL REFERENCES runner_install_command(command_id),
    runner_id UUID NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN
        ('download', 'verify', 'install', 'configure', 'validate')),
    status TEXT NOT NULL CHECK (status IN ('started', 'done', 'skipped')),
    detail TEXT CHECK (detail IS NULL OR char_length(detail) <= 256),
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_install_progress_command
    ON runner_install_progress(command_id, received_at);

-- 终态结果：result_id 幂等锚；同 id 同 payload 重放 = 200 duplicate。
CREATE TABLE runner_install_result (
    result_id UUID PRIMARY KEY,
    command_id UUID NOT NULL REFERENCES runner_install_command(command_id),
    runner_id UUID NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    phase TEXT CHECK (phase IN
        ('download', 'verify', 'install', 'configure', 'validate')),
    reason_code TEXT CHECK (reason_code IN
        ('hash_mismatch', 'path_outside_root', 'credential_unavailable',
         'install_failed', 'configure_failed', 'validate_failed')),
    installed_version TEXT,
    detail TEXT CHECK (detail IS NULL OR char_length(detail) <= 256),
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_install_result_command
    ON runner_install_result(command_id, received_at);

-- 安装审计账（追加式；operator = 发起 sub；凭据事件只记 key_id + fingerprint +
-- 长度，永不记值——TB-013 纪律，redaction 扫描断言锚定）。
CREATE TABLE runner_install_audit (
    audit_id UUID PRIMARY KEY,
    command_id UUID NOT NULL,
    runner_id UUID NOT NULL,
    action TEXT NOT NULL CHECK (action IN
        ('command.minted', 'command.offered', 'credential.delivered',
         'command.receipt_accepted', 'command.progress', 'command.succeeded',
         'command.failed', 'command.retracted')),
    operator TEXT,
    detail JSONB NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_install_audit_command
    ON runner_install_audit(command_id, occurred_at);

-- 运行时角色边界（0005 要求全部业务表恰 S/I/U/D）：新表授予 sem_app。
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_command TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_progress TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_result TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_install_audit TO sem_app;
