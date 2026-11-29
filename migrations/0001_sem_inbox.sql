-- SEM 私有持久化（Platform↔SEM 执行通道最小闭环）。
-- 0001: Inbox 幂等受理 + execution 基础设施快照 + release 台账。
-- SEM 不连 Platform PostgreSQL；本库仅承载基础设施事实。

-- 平台请求受理台账：request_id 为幂等键（客户端重试必须复用）。
CREATE TABLE inbox (
    request_id  UUID PRIMARY KEY,
    message_id  UUID NOT NULL,
    execution_id UUID NOT NULL,
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 执行的基础设施快照（单行/执行）。本批状态机最小闭环：accepted →
-- release_requested；Runner 绑定（WSS 派发）后续批次引入 binding_epoch。
CREATE TABLE execution (
    execution_id     UUID PRIMARY KEY,
    infrastructure_state TEXT NOT NULL CHECK (infrastructure_state IN
        ('accepted', 'release_requested')),
    prompt_content_type TEXT NOT NULL,
    prompt_body      TEXT NOT NULL,          -- opaque bytes；SEM 不解释内容
    harness_profile  TEXT NOT NULL,
    runner_requirements JSONB NOT NULL,
    correlation_id   UUID,
    binding_epoch    BIGINT,                 -- NULL = 未绑定（本批恒 NULL）
    runner_id        UUID,                   -- 绑定的 Runner（WSS 批次引入）
    release_id       UUID,                   -- 已受理的 release（幂等回执源）
    observed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    version          BIGINT NOT NULL DEFAULT 1
);

-- release 台账：disposition 原样保留供 duplicate 回执 echo。
CREATE TABLE release_log (
    release_id  UUID PRIMARY KEY,
    execution_id UUID NOT NULL,
    disposition TEXT NOT NULL CHECK (disposition IN
        ('bound_release_accepted', 'unbound_release_fenced')),
    accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
