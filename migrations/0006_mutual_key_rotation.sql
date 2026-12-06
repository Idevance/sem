-- 0006: SEM / Runner 双向密钥轮换 V1。
--
-- A. Runner 主动换钥的一次性凭证（注册码机制的最小复用）：
--    旧钥签名的换钥请求经 SEM 验证后签发一次性换钥凭证；最终切换仍由
--    既有 runner_key_rotation 幂等事务完成（凭证是**额外**授权条件，
--    不存在第二套公钥切换机制）。凭证与注册码同构（SHA-256 只存哈希、
--    条件消费、TTL），但落在独立表——结构性不可能被 redeem 当注册码用。
--
-- B. SEM Service Key 轮换通知账本：announce 落全局通知行；投递按 Runner
--    逐个实例化（绑定 computer_id/runner_id + 每 Runner 一次性 nonce），
--    ack 落行。通知明文 nonce 必须可重复投递（重发同一签名通知），
--    因此 runner 行存 nonce 明文 + 哈希；全局行不含任何 nonce。
--
-- 明文注册码 / 凭证 / nonce 哈希之外的敏感材料不入库：无私钥、无签名
-- 字节、无明文凭证（runner_rotation_credential 只存 SHA-256）。

-- ---------------------------------------------------------------------------
-- A. 一次性换钥凭证
-- ---------------------------------------------------------------------------
CREATE TABLE runner_rotation_credential (
    credential_id       UUID PRIMARY KEY,
    -- 绑定本次换钥请求（幂等锚 request_id）；历史行保留，一个 request_id
    -- 同时至多一个未消费未取代的"活"凭证（下方 partial unique 兜底；
    -- 重复申请先取代旧行再插入新行）。
    request_id          UUID NOT NULL,
    runner_id           UUID NOT NULL REFERENCES runner(runner_id),
    computer_id         UUID NOT NULL,
    -- SHA-256(32B random 分量)；与注册码表哈希域隔离（独立表 + 独立 UNIQUE）。
    random_code_hash    BYTEA NOT NULL UNIQUE CHECK (octet_length(random_code_hash) = 32),
    -- 绑定新公钥（SHA-256），提交切换时与 payload 逐字节核对。
    new_public_key_hash BYTEA NOT NULL CHECK (octet_length(new_public_key_hash) = 32),
    from_key_version    BIGINT NOT NULL CHECK (from_key_version >= 1),
    to_key_version      BIGINT NOT NULL CHECK (to_key_version >= 1),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,
    consumed_at         TIMESTAMPTZ,
    superseded_at       TIMESTAMPTZ,
    -- 消费与取代互斥；取代优先裁决（应用层同序）。
    CONSTRAINT ck_rotation_credential_terminal CHECK (
        NOT (consumed_at IS NOT NULL AND superseded_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX uq_rotation_credential_live_per_request
    ON runner_rotation_credential(request_id)
    WHERE consumed_at IS NULL AND superseded_at IS NULL;

CREATE INDEX idx_rotation_credential_runner ON runner_rotation_credential(runner_id);

-- ---------------------------------------------------------------------------
-- B. SEM Service Key 轮换通知账本
-- ---------------------------------------------------------------------------
CREATE TABLE sem_key_rotation_notice (
    notice_id           UUID PRIMARY KEY,
    old_key_id          TEXT NOT NULL,
    new_key_id          TEXT NOT NULL,
    new_public_key      BYTEA NOT NULL CHECK (octet_length(new_public_key) = 32),
    -- 每次 announce 严格 +1；Runner 侧以此为回滚防线（拒绝旧版本通知）。
    service_key_version BIGINT NOT NULL CHECK (service_key_version >= 1),
    issued_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,
    closed_at           TIMESTAMPTZ,
    closed_by           TEXT,
    close_reason        TEXT
);

-- 同一时间至多一个开放通知（操作员流程：announce → 全员 ack → 切换 → close）。
CREATE UNIQUE INDEX uq_sem_rotation_notice_open
    ON sem_key_rotation_notice((1)) WHERE closed_at IS NULL;

CREATE TABLE sem_key_rotation_runner_notice (
    notice_id       UUID NOT NULL REFERENCES sem_key_rotation_notice(notice_id),
    runner_id       UUID NOT NULL REFERENCES runner(runner_id),
    computer_id     UUID NOT NULL,
    -- 每 Runner 实例化的一次性 nonce。明文必须保留（重复投递同一签名通知），
    -- nonce_hash UNIQUE 是跨行碰撞防线。
    nonce           BYTEA NOT NULL CHECK (octet_length(nonce) = 32),
    nonce_hash      BYTEA NOT NULL UNIQUE CHECK (octet_length(nonce_hash) = 32),
    issued_at       TIMESTAMPTZ NOT NULL,
    acked_at        TIMESTAMPTZ,
    ack_key_version BIGINT,
    PRIMARY KEY (notice_id, runner_id)
);

CREATE INDEX idx_sem_rotation_runner_notice_runner ON sem_key_rotation_runner_notice(runner_id);

-- ---------------------------------------------------------------------------
-- 审计动作白名单扩展（0002 CHECK 的超集；append-only 触发器不变）
-- 新增：
--   runner.rotation_credential_issued      Runner 发起换钥（凭证签发）
--   runner.rotation_credential_superseded  同请求重新申请，旧凭证作废
--   sem.key_rotation_notice_issued         SEM 发起换钥（announce）
--   sem.rotation_notice_delivered          轮换通知已发送（随 verify 响应投递）
--   sem.rotation_notice_accepted           对方已接受（Runner 签名 ack 落账）
--   sem.key_rotation_notice_closed         轮换关闭（切换完成/过期/中止的裁决点）
-- ---------------------------------------------------------------------------
ALTER TABLE identity_audit_event DROP CONSTRAINT identity_audit_event_action_check;

ALTER TABLE identity_audit_event ADD CONSTRAINT identity_audit_event_action_check
    CHECK (action IN (
        'computer.created',
        'enrollment.issued',
        'enrollment.revoked',
        'enrollment.redeemed',
        'runner.enrolled',
        'runner.authenticated',
        'runner.key_rotated',
        'runner.key_recovered',
        'runner.rotation_credential_issued',
        'runner.rotation_credential_superseded',
        'sem.key_rotation_notice_issued',
        'sem.rotation_notice_delivered',
        'sem.rotation_notice_accepted',
        'sem.key_rotation_notice_closed'
    ));

-- ---------------------------------------------------------------------------
-- 运行时角色授权（0004 约定：新业务表必须同步扩展 sem_app 授权）
-- ---------------------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE, DELETE ON
    runner_rotation_credential,
    sem_key_rotation_notice,
    sem_key_rotation_runner_notice
TO sem_app;
