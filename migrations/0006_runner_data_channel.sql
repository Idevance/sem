-- 0006: Runner Data Channel V1（owner 批准的 HTTP 数据通道，见
-- docs/protocol/RUNNER-SEM-DATA-CHANNEL-V1-DRAFT.md）。
-- 不改动 0001–0005 的表与约束。核心不变量压进数据库层：
-- - 一台 Computer 至多一个非终结投递（部分唯一索引，协议 C3/§8.5）；
-- - 观测三态 started/exited/uncertain 的跨字段规则（协议 C4/§8.4）；
-- - 会话绑定 key_version，轮换/撤销即失效（应用层事务内 UPDATE）。
-- 心跳/资源过期永远不在此库中表达为进程退出事实（协议 §4.1）。

-- 数据通道会话：PoP（purpose=data_session）签发；key_version 绑定——
-- 轮换成功事务内撤销旧版本全部会话；admin 撤销同表。
CREATE TABLE runner_data_session (
    session_id  UUID PRIMARY KEY,
    runner_id   UUID NOT NULL REFERENCES runner(runner_id),
    computer_id UUID NOT NULL,
    key_version BIGINT NOT NULL CHECK (key_version >= 1),
    issued_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    transport   TEXT NOT NULL,
    -- 幂等锚点：同 request_id + 同 payload 重放返回原会话行。
    request_id  UUID NOT NULL UNIQUE,
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32)
);

CREATE INDEX idx_data_session_runner ON runner_data_session(runner_id);

-- 心跳：每 Runner 一行可替换状态。last_beat_at 是 SEM 服务端时钟——
-- 该表永远不是进程退出证据，只影响派发资格（协议 §4.1/§7）。
CREATE TABLE runner_heartbeat_state (
    runner_id UUID PRIMARY KEY REFERENCES runner(runner_id),
    last_beat_at TIMESTAMPTZ NOT NULL,
    supervisor_state TEXT NOT NULL CHECK (supervisor_state IN
        ('healthy', 'degraded', 'failed', 'unknown')),
    accepting_work BOOLEAN NOT NULL,
    draining BOOLEAN NOT NULL,
    active_execution_count INT NOT NULL CHECK (active_execution_count >= 0),
    boot_id UUID,
    runner_monotonic_uptime_ms BIGINT,
    transport TEXT NOT NULL
);

-- 资源快照：Field 语义整包存 JSONB（{"value": x} | {"unavailable": reason}），
-- 缺失键 = 未采集，绝不允许伪造零值（协议 §9）。
CREATE TABLE runner_resource_report (
    resource_report_id UUID PRIMARY KEY,
    runner_id UUID NOT NULL REFERENCES runner(runner_id),
    sampled_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    payload JSONB NOT NULL
);

CREATE INDEX idx_resource_report_runner
    ON runner_resource_report(runner_id, received_at DESC);

-- 执行投递台账：状态机 queued → delivered → receipt_accepted；
-- retracted/failed 为 SEM 侧终结。binding_epoch 与 execution 表列一致。
CREATE TABLE execution_delivery (
    delivery_id UUID PRIMARY KEY,
    execution_id UUID NOT NULL REFERENCES execution(execution_id),
    runner_id UUID NOT NULL REFERENCES runner(runner_id),
    computer_id UUID NOT NULL,
    binding_epoch BIGINT NOT NULL CHECK (binding_epoch >= 1),
    harness_profile TEXT NOT NULL,
    prompt_content_type TEXT NOT NULL,
    prompt_body TEXT NOT NULL,           -- opaque；SEM 不解释
    correlation_id UUID,
    state TEXT NOT NULL CHECK (state IN
        ('queued', 'delivered', 'receipt_accepted', 'retracted', 'failed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at TIMESTAMPTZ,
    receipt_accepted_at TIMESTAMPTZ,
    release_requested_at TIMESTAMPTZ,
    release_delivered_at TIMESTAMPTZ,
    CONSTRAINT ck_delivery_handout CHECK (
        (state != 'delivered' OR delivered_at IS NOT NULL)
        AND (state != 'receipt_accepted' OR receipt_accepted_at IS NOT NULL)
        AND (release_delivered_at IS NULL OR release_requested_at IS NOT NULL)
    )
);

-- C3：一台 Computer 至多一个非终结投递。
CREATE UNIQUE INDEX uq_delivery_active_per_computer
    ON execution_delivery(computer_id)
    WHERE state IN ('queued', 'delivered', 'receipt_accepted');

CREATE INDEX idx_delivery_poll
    ON execution_delivery(state, created_at);

-- 执行观测：追加式事实台账。payload_hash 支撑 observation_id 幂等裁决。
CREATE TABLE execution_observation (
    observation_id UUID PRIMARY KEY,
    delivery_id UUID NOT NULL REFERENCES execution_delivery(delivery_id),
    execution_id UUID NOT NULL,
    runner_id UUID NOT NULL,
    binding_epoch BIGINT NOT NULL,
    observation_type TEXT NOT NULL CHECK (observation_type IN
        ('started', 'exited', 'uncertain')),
    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    exit_kind TEXT CHECK (exit_kind IN ('code', 'signal', 'unknown')),
    exit_code INT,
    exit_signal INT,
    process_identity JSONB,
    reason TEXT,
    payload_hash BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    -- C4 跨字段规则：started 带进程身份；exited 三选一；
    -- uncertain 必须带 reason 且绝无 exit 字段。
    CONSTRAINT ck_observation_started CHECK (
        observation_type != 'started'
        OR (process_identity IS NOT NULL AND exit_kind IS NULL)
    ),
    CONSTRAINT ck_observation_exited CHECK (
        observation_type != 'exited'
        OR (
            exit_kind = 'code'    AND exit_code   IS NOT NULL AND exit_signal IS NULL
            OR exit_kind = 'signal'  AND exit_signal IS NOT NULL AND exit_code  IS NULL
            OR exit_kind = 'unknown' AND exit_code   IS NULL     AND exit_signal IS NULL
        )
    ),
    CONSTRAINT ck_observation_uncertain CHECK (
        observation_type != 'uncertain'
        OR (reason IS NOT NULL AND exit_kind IS NULL AND exit_code IS NULL
            AND exit_signal IS NULL)
    ),
    -- uncertain 是非正证据：永不携带进程身份冒充退出证据（§4.1）。
    CONSTRAINT ck_observation_no_exit_fields_without_exited CHECK (
        (observation_type = 'exited') = (exit_kind IS NOT NULL)
    )
);

CREATE INDEX idx_observation_delivery
    ON execution_observation(delivery_id, received_at);

-- 数据通道会话签发复用 challenge 端点：purpose CHECK 扩展 data_session
--（0002 的约束不可直接 ALTER，先删后建；数据不受影响）。
ALTER TABLE runner_auth_challenge
    DROP CONSTRAINT runner_auth_challenge_purpose_check;
ALTER TABLE runner_auth_challenge
    ADD CONSTRAINT runner_auth_challenge_purpose_check
    CHECK (purpose IN ('authenticate', 'key_rotation', 'data_session'));

-- 运行时角色边界（0005 要求全部业务表恰 S/I/U/D）：新表授予 sem_app。
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_data_session TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_heartbeat_state TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON runner_resource_report TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON execution_delivery TO sem_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON execution_observation TO sem_app;
