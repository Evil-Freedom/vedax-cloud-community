// Shared pure utilities for VedaX Cloud 1.0 (zero DOM side effects except setHtml).
const MAX_TS_MS = 4102444800000
const MAX_TS_S = 4102444800
export const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k)
export const isPlainObject = v => !!v && typeof v === 'object' && !Array.isArray(v)
export const isSafeNonNegInt = n => Number.isSafeInteger(n) && n >= 0
export const isFinitePct = n => typeof n === 'number' && Number.isFinite(n) && n >= 0 && n <= 100
export const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;')
export const pad = n => String(n).padStart(2, '0')
export const isValidTsMs = at => Number.isSafeInteger(at) && at > 0 && at < MAX_TS_MS
export const isValidTsSec = at => Number.isFinite(at) && at > 0 && at < MAX_TS_S
export const isValidDay = s => typeof s === 'string' && s.length === 10 && /^\d{4}-\d\d-\d\d$/.test(s) && Number.isFinite(Date.parse(s)) && new Date(s).toISOString().startsWith(s)
const datePart = d => [d.getFullYear(), pad(d.getMonth()+1), pad(d.getDate())].join('-')
const timePart = d => [d.getHours(), d.getMinutes(), d.getSeconds()].map(pad).join(':')
export const localTime = (ms, fallback = '—') => isValidTsMs(ms) ? timePart(new Date(ms)) : fallback
export const localStamp = ms => datePart(new Date(ms)).slice(5) + ' ' + localTime(ms).slice(0,5)
export const localShort = (sec, fallback = 'UNKNOWN') => isValidTsSec(sec) ? localStamp(Math.trunc(sec*1000)) : fallback
export function setHtml(el, html) {
 if (!el || el._vxHtml === html) return false
 el._vxHtml = html
 el.innerHTML = html
 return true
}
