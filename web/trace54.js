// A fixed vocabulary and per-metric nulls across the native, web and embedded desk views.
import { isFinitePct, isValidTsMs, localTime, localStamp } from './shared.js'
export const fields = ['CPU', '内存', '磁盘']
export const fmt = v => isFinitePct(v) ? v.toFixed(1) + '%' : '—'
export const time54 = localTime
export const tick54 = (t, h) => h === 24 ? (isValidTsMs(t) ? localStamp(t) : '—') : time54(t)
export function series54(m, id, hours = 24) {
 const raw = m.history54?.[id], end = m.server, now = m.nodes?.[id], out = []
 if (Array.isArray(raw) && raw.length <= 180) for (const line of raw) {
  if (!Array.isArray(line) || line.length !== 4) continue
  const [t, ...v] = line
  if (!Number.isSafeInteger(t) || t <= 0 || t > end || t < end - hours * 3600000 || t <= (out.at(-1)?.at || 0)) continue
  const values = v.map((n, i) => Number.isInteger(n) && n >= 0 && n <= 1000 ? n / 10 : null)
  out.push({ at: t, values })
 }
 if (now?.state === 'fresh' && Number.isSafeInteger(now.at) && now.at <= end && now.at > (out.at(-1)?.at || 0) && end - now.at < 90000) {
  const values = [now.cpu, now.memory, now.disk].map(v => isFinitePct(v) ? v : null)
  if (values.some(isFinitePct)) out.push({ at: now.at, values })
 }
 return out
}
const colors = ['var(--vx-cpu)', 'var(--vx-mem)', 'var(--vx-disk)']
function paths(rows, index, x, end) {
 let chain = '', last = 0, svg = '', cx = '', cy = '', samples = 0
 const color = colors[index]
 const finish = () => {
  if (samples === 1) svg += '<circle cx="' + cx + '" cy="' + cy + '" r="3" fill="' + color + '"/>'
  if (samples > 1) svg += '<path d="' + chain + '" stroke="' + color + '" stroke-width="2.3" fill="none" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>'
  samples = 0; last = 0; chain = ''
 }
 for (const p of rows) {
  const value = p.values[index]
  if (!isFinitePct(value)) { finish(); continue }
  if (last && p.at - last > (end - last > 3600000 ? 780000 : 200000)) finish()
  cx = x(p.at).toFixed(2); cy = (95 - .9 * value).toFixed(2)
  chain += (samples ? ' L' : 'M') + cx + ' ' + cy
  last = p.at; samples++
 }
 finish()
 return svg
}
export function graph54(rows, indices, end, hours) {
 const max = rows.at(-1)?.at
 if (!max || !rows.some(r => indices.some(i => isFinitePct(r.values[i])))) return '<div class="ft54empty">这个时段没有有效采样</div>'
 const floor = end - hours * 3600000
 const x = t => 6 + 508 * Math.min(1, Math.max(0, (t - floor) / (end - floor)))
 return '<svg viewBox="0 0 520 100" preserveAspectRatio="none" role="img" aria-label="' + indices.map(i => fields[i]).join('、') + ' 使用率，范围 0 至 100%"><path d="M6 5H514M6 50H514M6 95H514" stroke="currentColor" opacity=".12" stroke-dasharray="3 3"/>' + indices.map(i => paths(rows, i, x, end)).join('') + '</svg>'
}
export function stat54(rows, i) {
 const arr = rows.map(p => p.values[i]).filter(isFinitePct)
 if (!arr.length) return '暂无有效采样'
 const avg = arr.reduce((a, b) => a + b, 0) / arr.length
 return arr.length + ' 点 · 均值 ' + fmt(avg) + ' · 峰值 ' + fmt(Math.max(...arr))
}
export function resources54(rows, end, hours) {
 const choose = [1, 6, 24].map(h => '<button type="button" data-cf="range:' + h + '" aria-pressed="' + (hours === h) + '">' + h + ' 小时</button>').join('')
 const labels = fields.map((label, i) => '<span><b><i class="series' + i + '"></i>' + label + '</b><small>' + stat54(rows, i) + '</small></span>').join('')
 return '<div class="vxTrace54"><div class="vx54period">' + choose + '</div>' + graph54(rows, [0, 1, 2], end, hours) +
  '<div class="vx54axis"><span>' + tick54(end - hours * 3600000, hours) + '</span><span>本地时间 · 0–100%</span><span>' + tick54(end, hours) + '</span></div><div class="vx54legend">' + labels + '</div></div>'
}
export function events54(rows) {
 const events = []
 for (const n of rows) {
  const samples = n.samples54 || []
  let prior = null
  for (const x of samples) {
   const high = fields.filter((v, i) => isFinitePct(x.values[i]) && x.values[i] >= 90)
   const state = !x.values.some(isFinitePct) ? '采样缺失' : high.length ? high.join('、') + ' ≥ 90%' : ''
   if (state !== prior && (state || prior)) events.push({ id: n.id, name: n.name, title: state || '采样恢复', at: x.at })
   prior = state
  }
 }
 return events.sort((a, b) => b.at - a.at)
}
