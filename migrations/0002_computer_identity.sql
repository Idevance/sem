-- 0002: Computer 身份 / 一次性注册码 / Runner 注册与密钥生命周期 / 身份审计。
-- 不改动 0001 的 inbox/execution/release_log。
-- 身份不变量落 PostgreSQL 层：ComputerId 永久唯一、一机一有效 Runner
-- (partial unique)、一 Runner 一有效公钥 (partial unique)、已消费/已撤销
-- 互斥且不可复活；明文注册码/nonce 永不入库（只存 SHA-256 哈希）。

CREATE TABLE computer (
    computer_id  UUID PRIMARY KEY,
    status       TEXT NOT NULL CHECK (status IN ('active', 'retired')),
    display_name TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at   TIMESTAMPTZ,
    CONSTRAINT ck_computer_terminal CHECK ((status = 'retired') = (retired_at IS NOT NULL))
);

CREATE TABLE computer_enrollment_code (
    enrollment_code_id    UUID PRIMARY KEY,
    computer_id           UUID NOT NULL REFERENCES computer(computer_id),
    -- SHA-256(32B random 分量)；碰撞域 2^256，UNIQUE 只是额外防线。
    random_code_hash      BYTEA NOT NULL UNIQUE CHECK (octet_length(random_code_hash) = 32),
    created_by            TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at            TIMESTAMPTZ NOT NULL,
    consumed_at           TIMESTAMPTZ,
    revoked_at            TIMESTAMPTZ,
    revoked_by            TEXT,
    consumed_by_runner_id UUID,
    -- 撤销与消费互斥；撤销优先裁决（应用层同序）。
    CONSTRAINT ck_enrollment_terminal CHECK (
        NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)
    )
);

CREATE INDEX idx_enrollment_computer ON computer_enrollment_code(computer_id);

CREATE TABLE runner (
    runner_id             UUID PRIMARY KEY,
    computer_id           UUID NOT NULL REFERENCES computer(computer_id),
    status                TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    current_key_version   BIGINT NOT NULL CHECK (current_key_version >= 1),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_authenticated_at TIMESTAMPTZ,
    metadata              JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- V1 Option A：每台 Computer 最多一个有效 Runner registration（数据库层兜底）。
CREATE UNIQUE INDEX uq_runner_active_per_computer ON runner(computer_id) WHERE status = 'active';

CREATE TABLE runner_public_key (
    runner_id    UUID NOT NULL REFERENCES runner(runner_id),
    key_version  BIGINT NOT NULL CHECK (key_version >= 1),
    algorithm    TEXT NOT NULL CHECK (algorithm = 'ed25519'),
    public_key   BYTEA NOT NULL CHECK (octet_length(public_key) = 32),
    status       TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at   TIMESTAMPTZ,
    PRIMARY KEY (runner_id, key_version),
    CONSTRAINT ck_key_terminal CHECK ((status = 'active') = (revoked_at IS NULL))
);

-- 每个 Runner 只有一把当前有效公钥。
CREATE UNIQUE INDEX uq_runner_one_active_key ON runner_public_key(runner_id) WHERE status = 'active';

CREATE TABLE runner_auth_challenge (
    challenge_id UUID PRIMARY KEY,
    runner_id    UUID NOT NULL REFERENCES runner(runner_id),
    computer_id  UUID NOT NULL,
    purpose      TEXT NOT NULL CHECK (purpose IN ('authenticate', 'key_rotation')),
    nonce_hash   BYTEA NOT NULL CHECK (octet_length(nonce_hash) = 32),
    -- challenge 绑定签发时的当前 key version；轮换/认证时校验未漂移。
    key_version  BIGINT NOT NULL CHECK (key_version >= 1),
    issued_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ
);

CREATE INDEX idx_challenge_runner ON runner_auth_challenge(runner_id);

-- redeem 幂等锚点：request_id 全局唯一；成功后同 request_id 重放返回原结果，
-- 不同 payload 拒绝（payload_hash 比较）。失败的兑换不落行。
CREATE TABLE runner_enrollment_request (
    request_id         UUID PRIMARY KEY,
    enrollment_code_id UUID NOT NULL REFERENCES computer_enrollment_code(enrollment_code_id),
    computer_id        UUID NOT NULL,
    runner_id          UUID NOT NULL,
    payload_hash       BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    outcome            TEXT NOT NULL CHECK (outcome = 'enrolled'),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- key rotation 幂等锚点：语义同上（from/to 版本用于回执）。
CREATE TABLE runner_key_rotation (
    request_id          UUID PRIMARY KEY,
    runner_id           UUID NOT NULL REFERENCES runner(runner_id),
    from_key_version    BIGINT NOT NULL,
    to_key_version      BIGINT NOT NULL,
    new_public_key_hash BYTEA NOT NULL CHECK (octet_length(new_public_key_hash) = 32),
    payload_hash        BYTEA NOT NULL CHECK (octet_length(payload_hash) = 32),
    outcome             TEXT NOT NULL CHECK (outcome = 'rotated'),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 追加式身份审计；无 UPDATE/DELETE 代码路径，纠错只能追加 superseding 事件。
CREATE TABLE identity_audit_event (
    event_id           UUID PRIMARY KEY,
    occurred_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    action             TEXT NOT NULL CHECK (action IN (
        'computer.created',
        'enrollment.issued',
        'enrollment.revoked',
        'enrollment.redeemed',
        'runner.enrolled',
        'runner.authenticated',
        'runner.key_rotated',
        'runner.key_recovered'
    )),
    computer_id        UUID,
    runner_id          UUID,
    enrollment_code_id UUID,
    key_version        BIGINT,
    operator           TEXT,
    detail             JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_audit_computer ON identity_audit_event(computer_id, occurred_at);
