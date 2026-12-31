import { hasOwn, isSafeNonNegInt, isValidTsSec, localShort } from './shared.js'
const names = ['local']
const node = k => ['本机'][names.indexOf(k)] || '其他节点'
const labels = { BLOCKED:'已阻止', REJECTED:'审批已拒绝', AWAITING_APPROVAL:'待审批', HEALTHY: '正常', DEGRADED: '降级', DOWN: '离线', STALE: '已过期', PENDING: '待处理', RUNNING: '执行中', FAILED: '失败', SUCCEEDED: '已完成', CANCELLED: '已取消', ROLLED_BACK: '已回滚', active: '活动中', recovered: '已恢复' }
const kinds = { survey: '巡检', apply_file: '策略恢复', snapshot: '安全备份', verify: '备份检查' }
const events = { 'SERVICE UNHEALTHY': '服务异常', 'RESOURCE': '资源告警', 'POLICY': '采样策略异常', 'BACKUP': '备份检查' }
const ts = isValidTsSec
const clock = localShort
function overview(b, now) {
 const h = b.sections?.hosts, s = b.sections?.services, q = s?.summary
 if (b.freshness === 'STALE' || (ts(b.ts) && now - b.ts >= 60)) return { error: '已过期' }
 if (!ts(b.ts) || b.ts > now + 30 || b.freshness !== 'FRESH') return { error: 'UNKNOWN' }
 const hosts = names.map(k => {
  const x = h?.status === 'ok' && Array.isArray(b.hosts) && b.hosts.find(r => r?.id === k)
  const state = x?.freshness === 'STALE' ? 'STALE' : x?.freshness === 'FRESH' && ['HEALTHY', 'DEGRADED', 'DOWN'].includes(x.status) && (x.status !== 'HEALTHY' || x.trusted === true) ? x.status : 'UNKNOWN'
  return { node: node(k), state, age: Number.isFinite(x?.age_s) && x.age_s >= 0 ? Math.floor(x.age_s) : null }
 })
 const ok = s?.status === 'ok' && q && [q.total, q.healthy, q.unhealthy, q.unknown].every(isSafeNonNegInt) && q.total === q.healthy + q.unhealthy + q.unknown
 return { hosts, at: clock(b.ts), stats: ok ? [q.total, q.healthy, q.unhealthy, q.unknown] : null, reason: s?.status === 'stale' ? '已过期' : s?.status === 'forbidden' ? '无权限' : 'UNKNOWN' }
}
function tasks(b) {
 if (!Array.isArray(b.tasks) || b.tasks.length > 10 || !b.tasks.every(t => ['PENDING', 'RUNNING', 'FAILED', 'SUCCEEDED', 'ROLLED_BACK', 'CANCELLED', 'REJECTED', 'BLOCKED', 'AWAITING_APPROVAL'].includes(t?.status))) throw Error()
 if (b.scope !== 'local' || b.tasks.some(x => x.host_id !== 'local' || !ts(x.created_at))) throw Error()
 return { items: b.tasks.map(t => ({ node: node(t.host_id), kind: hasOwn(kinds, t.kind) ? kinds[t.kind] : '其他任务', state: t.status, at: clock(t.created_at) })) }
}
function history(b) {
 if (!Array.isArray(b.items) || !isSafeNonNegInt(b.total) || b.items.length !== Math.min(b.total, 10)) throw Error()
 return {
  total: b.total,
  items: b.items.map(x => {
   if (!['active', 'recovered'].includes(x?.state)) throw Error()
   return { node: node(x.node), kind: hasOwn(events, x.event_type) ? events[x.event_type] : '其他事件', at: clock(x.last_seen), state: x.state, level: ({ WARN: '警告', ERROR: '错误', WARNING: '警告', CRITICAL: '严重', INFO: '提示' })[['WARN', 'ERROR', 'WARNING', 'CRITICAL', 'INFO'].includes(x.severity) ? x.severity : ''] || 'UNKNOWN' }
  })
 }
}
export { overview, tasks, history, labels, names, node, kinds, events, ts, clock }
