-- 0011: Runner 心跳主机环境上报（IVP-SEM-RUNNER-DATA-001 additive）。
-- 心跳 payload 新增可选 host_env（ip/os/os_version/arch，全字段可选），
-- 覆盖既有 0006 心跳表：四列全 nullable、无默认值——旧行/未上报字段保持
-- NULL，语义为「未采集」，绝不伪造零值。语义与 0006 一致：心跳是每 Runner
-- 一行的可替换状态，新心跳整行覆盖（host_env absent → 各列回置 NULL，
-- 不保留旧值）。SEM 原样存储，不做 IP/OS 语义校验（长度 ≤128 由应用层
-- 422 裁决）；本迁移只加列，不改任何约束、不涉及新表授权（0005 边界下
-- sem_app 对该表已有整表 S/I/U/D，列级无需新 GRANT）。
ALTER TABLE runner_heartbeat_state ADD COLUMN host_ip TEXT;
ALTER TABLE runner_heartbeat_state ADD COLUMN os_name TEXT;
ALTER TABLE runner_heartbeat_state ADD COLUMN os_version TEXT;
ALTER TABLE runner_heartbeat_state ADD COLUMN arch TEXT;
