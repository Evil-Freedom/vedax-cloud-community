import assert from 'node:assert/strict'
import { esc, isValidDay } from '../web/shared.js'
import { series54, fmt } from '../web/trace54.js'
import { labels, overview } from '../web/parts.js'
import '../web/ops.mjs'

const now = Date.now()
const point = [now - 1500, 923, null, 841]
const rows = series54({
  server: now,
  history54: { local: [point, point, [now + 1, 1000, 1000, 0]] },
  nodes: { local: { state:'fresh', at:now, cpu:9, memory:101, disk:0 } }
}, 'local')
assert.deepEqual(rows.map(r => r.values), [[92.3, null, 84.1], [9, null, 0]])
assert.equal(fmt(null), '—')
assert.equal(fmt(0), '0.0%')
assert.equal(esc('<a title="&">'), '&lt;a title=&quot;&amp;&quot;&gt;')
assert.equal(isValidDay('2025-02-29'), false)
assert.equal(overview({freshness:'STALE'}, now/1000).error, '已过期')
assert.equal(labels.REJECTED, '审批已拒绝')
assert.notEqual(labels.REJECTED, labels.FAILED)
console.log('Web contract checks passed (8)')
