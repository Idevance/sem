-- 0017: 平台 release 终态化存量滞留投递（演练断点 B 修复回填）。
--
-- 缺陷：bound release（bound_release_accepted）此前只对
-- delivered/receipt_accepted 投递打 release_requested_at，不迁移终态；
-- Runner 对无绑定进程的 release 诚实不产 observation，投递永久滞留在
-- 活跃状态——uq_delivery_active_per_computer 占死 C3 计算机槽位，
-- allocator select_candidate 的「占用中」排除谓词（state IN
-- ('queued','delivered','receipt_accepted')）把该计算机永久排除，
-- 后续 execution 在唯一合格计算机上无限 NO_ELIGIBLE_COMPUTER 重试。
--
-- 修复语义（与 request_release 新行为一致）：平台释放即交付终结——
-- release_log + release_requested_at 承载 tagged fact，Runner 无需伪造
-- observation。本迁移把全部已打标（release_requested_at IS NOT NULL）
-- 仍滞留活跃状态的投递一次性迁移到终态 retracted，计算机槽位与派发
-- 资格立即恢复。release_requested_at 是 release 终态与 pre-claim
-- retracted（release_requested_at IS NULL）的区分锚点；release 指令
-- 对尚未交接（release_delivered_at IS NULL）的投递仍由 poll 恰一次
-- 交接（交接谓词含 release-pending 的 retracted 投递）。
--
-- 幂等：迁移后 state='retracted' 不再命中谓词；新代码路径不再产生
-- 该形态的滞留行。
UPDATE execution_delivery
SET state = 'retracted'
WHERE release_requested_at IS NOT NULL
  AND state IN ('delivered', 'receipt_accepted');
