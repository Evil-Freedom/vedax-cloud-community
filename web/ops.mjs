import { overview, tasks, history, labels } from './parts.js'
export async function readOps(get, now = Date.now() / 1000) {
 const fail = error => ({ overview: { error }, tasks: { error }, history: { error } })
 try {
  const r = await get('/api/ops/desk-summary', { method: 'GET', redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(4000) })
  if ([401, 403].includes(r.status)) return fail('无权限')
  if (r.status !== 200 || !r.headers.get('content-type')?.includes('application/json')) return fail('UNKNOWN')
  const b = await r.json()
  if (b?.ok !== true || b.version !== 1) return fail('UNKNOWN')
  function part(f, x) { try { return x ? f(x, now) : { error: 'UNKNOWN' } } catch { return { error: 'UNKNOWN' } } }
  return { overview: part(overview, b.overview), tasks: part(tasks, b.tasks), history: part(history, b.history) }
 } catch { return fail('UNKNOWN') }
}
const status = k => `<span class="flag ${k}">${labels[k] || 'UNKNOWN'}</span>`
const empty = s => `<div class="missing">${s || 'UNKNOWN'}</div>`
export function operations(data, icon) {
 const { overview: o = {}, tasks: t = {}, history: h = {} } = data || {}
 const count = (a, k) => a.filter(x => x.state === k).length
 const row = (x, isHistory = false) => `<div class="opitem"><div><b>${isHistory ? x.kind + ' · ' + x.level : x.kind}</b> · ${x.node}<small>${isHistory ? '最近发生' : '创建'} ${x.at}</small></div>${status(x.state)}</div>`
 const title = (i, n) => `<h2><i class="${i}">${icon(i)}</i>${n}<label>${'只读'}</label></h2>`
 return `<div class="ops">
 <div class="ophead"><b>运维概览</b><span>${'只读快照'} · 本地时间</span></div>
 <article data-part="overview">${title('ops', '服务器与服务')}
 ${o.hosts ? `<div class="machines"><div>${o.hosts.map(x => `<div class="machine"><b>${x.node}</b><small>${x.age === null ? '采样时间未知' : x.age + ' 秒前采集（快照时）'}</small>${status(x.state)}</div>`).join('')}</div>
 <div class="meters">${o.stats ? o.stats.map((v, i) => `<div><b>${v}</b><small>${['受管服务', '正常', '异常', '未知'][i]}</small></div>`).join('') : empty(o.reason)}</div></div><small class="asat">快照时间 ${o.at} · 仅统计看板受管服务</small>` : empty(o.error === 'UNKNOWN' ? 'UNKNOWN · 暂无有效看板快照' : o.error)}
 </article>
 <div class="twins"><article data-part="tasks">${title('task', '运维待办 · 本机')}
 ${t.items ? `<div class="counts">最近 ${t.items.length} 条任务　<b>${count(t.items, 'PENDING') + count(t.items, 'AWAITING_APPROVAL')} 待处理</b>　${count(t.items, 'RUNNING')} 执行中</div>${t.items.filter(x => ['PENDING', 'RUNNING', 'FAILED', 'REJECTED', 'BLOCKED', 'AWAITING_APPROVAL'].includes(x.state)).map(x => row(x)).join('') || empty('本批次没有待办或异常任务')}` : empty(t.error === 'UNKNOWN' ? 'UNKNOWN · 任务数据不可用' : t.error)}
 </article><article data-part="history">${title('bell', '历史告警 · 近 24 小时')}
 ${h.items ? `<div class="counts">最近 ${h.items.length} 条事件　<b>${count(h.items, 'active')} 活动中</b>　${count(h.items, 'recovered')} 已恢复</div>${h.items.map(x => row(x, true)).join('') || empty('近 24 小时快照未见告警')}` : empty(h.error === 'UNKNOWN' ? 'UNKNOWN · 暂无可核实的告警快照' : h.error)}
 </article></div></div>`
}
