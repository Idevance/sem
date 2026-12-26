-- 0018: execution 生命周期状态映射（DEV-TASK-162；断点 E 修复）。
--
-- 缺陷：execution.infrastructure_state 停在受理层 accepted，不随交付/执行
-- 生命周期推进。ai-pm sync_round 的 classify_sem_state(accepted)=NoOp →
-- run 永 queued → 不达终态 → release 补偿扫描永不触发 → delivery 占坑
--（uq_delivery_active_per_computer）且 run 无自愈。首链演练 attempt 3/4/5
-- 三度手工腾坑实证（2026-12-26，DEV-TASK-154 断点 E 登记）。
--
-- 本迁移只做 additive 词表扩列与秩函数引入，不 UPDATE 任何既有行：
-- 存量 accepted 行由下一次生命周期事件（claim / receipt / observation /
-- release）经代码路径自然推进，不追改历史。
--
-- 生命周期词表与秩（DB 层只声明 SEM 实际会写的状态；wire 枚举
-- InfrastructureState 维持协议侧全量声明，本迁移不扩 wire 词表之外的态）：
--
--   accepted(0) ─ claim 绑定 → bound(1) ─ 回执受理 → starting(2)
--   ─ observation started → running(3) ─ observation exited → exited(4)
--   release 受理：bound_release_accepted → released(5)；
--                 unbound_release_fenced → released_unbound(5)。
--   release_requested(5) 为既有遗留终态（0001 词表；继续可读、不再新写）。
--
-- 单调守卫：所有生命周期状态写必须携带
--   sem_execution_state_rank(infrastructure_state)
--     < sem_execution_state_rank($new)
-- 谓词，迟到/重放事件（如 exited 后的迟到 started、running 后的迟到
-- 回执）不得回退已推进状态。秩相同时谓词为假 → 幂等 no-op。

ALTER TABLE execution DROP CONSTRAINT execution_infrastructure_state_check;
ALTER TABLE execution
    ADD CONSTRAINT execution_infrastructure_state_check
    CHECK (infrastructure_state IN
        ('accepted', 'bound', 'starting', 'running', 'exited',
         'release_requested', 'released', 'released_unbound'));

-- 状态秩：单调推进守卫的唯一排序权威（代码侧不得私设秩表）。
-- 输入域由 execution_infrastructure_state_check 约束封闭；未知值返回
-- NULL（NULL 参与比较恒为假 → 守卫拒绝推进，fail-safe 不 fail-open）。
CREATE FUNCTION sem_execution_state_rank(state TEXT) RETURNS INTEGER
    LANGUAGE sql
    IMMUTABLE
    PARALLEL SAFE
    RETURNS NULL ON NULL INPUT
    AS $$
    SELECT CASE state
        WHEN 'accepted' THEN 0
        WHEN 'bound' THEN 1
        WHEN 'starting' THEN 2
        WHEN 'running' THEN 3
        WHEN 'exited' THEN 4
        WHEN 'release_requested' THEN 5
        WHEN 'released' THEN 5
        WHEN 'released_unbound' THEN 5
    END
$$;

COMMENT ON FUNCTION sem_execution_state_rank(TEXT) IS
    'Monotonic rank of execution.infrastructure_state for advance-only guards (DEV-TASK-162); input domain closed by execution_infrastructure_state_check, unknown values rank NULL so guard comparisons are false.';
COMMENT ON CONSTRAINT execution_infrastructure_state_check ON execution IS
    'Lifecycle vocabulary (DEV-TASK-162): accepted → bound → starting → running → exited, release acceptance → released / released_unbound; release_requested is the legacy terminal from 0001 (read-only, no longer written).';

GRANT EXECUTE ON FUNCTION sem_execution_state_rank(TEXT) TO sem_app;
