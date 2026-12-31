import { esc, setHtml, localTime, localShort } from './shared.js'
import { series54, resources54, fmt, fields } from './trace54.js'
import { overview, tasks, history as parseHistory } from './parts.js'
import { operations } from './ops.mjs'

const $ = s => document.querySelector(s)
const root = $('#root')
let user = null, view = null, interval, hours = 1, epoch = 0
let runId = null, lastAnswer = '', chatSession = null, pending = false
const paths = {
  main: 'M3 11L12 3L21 11M5 10V21H10V15H14V21H19V10',
  run: 'M7 4H20V20H7ZM4 7H9M4 12H9M4 17H9M12 9H17M12 13H16',
  agent: 'M3 5H21V17H11L5 21V17H3ZM7 11H9L11 8L13 14L15 11H17',
  refresh: 'M20 10A8 8 0 1 0 18 17M20 4V10H14',
  exit: 'M11 4H4V20H11M10 12H21M16 7L21 12L16 17',
  ops: 'M3 5H21V12H3ZM3 16H21V20H3ZM7 8H10',
  task: 'M5 4H19V20H5ZM8 12L11 15L16 9',
  bell: 'M5 17H19L17 14V10A5 5 0 0 0 7 10V14ZM10 20H14',
  lock: 'M6 10H18V20H6ZM8 10V7A4 4 0 0 1 16 7V10M12 14V16',
  graph: 'M2 13H6L9 4L14 20L17 12H22',
  back: 'M20 12H4M11 5L4 12L11 19',
}
const icon = name => '<svg class="ico" aria-hidden="true" viewBox="0 0 24 24"><path d="' + paths[name] + '"/></svg>'
const mark = '<div class="brand"><span class="brandMark" aria-hidden="true"><svg viewBox="0 0 36 36"><path d="M6 8L17 29L30 6M13 8L17 16L21 8"/></svg></span><div>VedaX Cloud<small>COMMUNITY</small></div></div>'
const allowed = k => user?.capabilities.includes(k)
const statuses = {
  HEALTHY:'运行正常', DEGRADED:'需要关注', STALE:'采样已过期', UNKNOWN:'状态未知', BLOCKED:'已阻止',
  QUEUED:'已排队', PRECHECK:'预检中', RUNNING:'执行中', SUCCEEDED:'已完成', FAILED:'失败',
  AWAITING_APPROVAL:'待审批', ROLLED_BACK:'已回滚', ROLLING_BACK:'正在回滚', CANCELLED:'已取消',
  VERIFYING:'验证中', SKIPPED:'已跳过', PENDING:'等待中', REJECTED:'审批已拒绝', OK:'正常', FAIL:'异常',
  COMPLETED:'已完成', INTERRUPTED:'已中断', UNAVAILABLE:'未配置',
}
function badge(code) {
  const safe = Object.hasOwn(statuses, code) ? code : 'UNKNOWN'
  return '<span class="flag ' + safe + '">' + statuses[safe] + '</span>'
}
function note(message='') {
  $('#notice').textContent = message
  $('#notice').hidden = !message
}
function ask(title, text, action) {
  const d = $('#decision')
  $('#question').textContent = title
  $('#impact').textContent = text
  $('#confirm').textContent = action
  d.returnValue = ''
  d.showModal()
  return new Promise(resolve => d.addEventListener('close', () => resolve(d.returnValue === 'yes'), {once:true}))
}
async function api(path, payload) {
  const options = {cache:'no-store', redirect:'error', credentials:'same-origin', signal:AbortSignal.timeout(40000)}
  if (payload !== undefined) {
    options.method = 'POST'
    options.headers = {'Content-Type':'application/json'}
    if (user) options.headers['X-CSRF-Token'] = user.csrf
    options.body = JSON.stringify(payload)
  }
  const response = await fetch('/api/' + path, options)
  const data = await response.json()
  if (!response.ok) {
    if (response.status === 401 && path !== 'auth/login') login()
    throw Error((data.error || '请求未完成') + ' · ' + response.status)
  }
  return data
}
function login() {
  clearInterval(interval)
  epoch++
  view = user = runId = chatSession = null
  lastAnswer = ''
  note()
  root.innerHTML = '<main id="content" class="login"><section><div class="loginBox">' + mark +
    '<h1>登录运维控制台</h1><p>请使用此实例的本地账户。</p>' +
    '<form id="login"><label>用户名<input name="username" required autocomplete="username" maxlength="48"></label>' +
    '<label>口令<input name="password" type="password" required autocomplete="current-password" maxlength="256"></label>' +
    '<p class="error" role="alert" id="loginError"></p><button class="primary">登录</button></form></div>' +
    '<footer>VedaX Cloud Community <span>1.0 RC1</span></footer></section></main>'
  $('#login').onsubmit = async e => {
    e.preventDefault()
    const form = e.target
    const btn = form.querySelector('button')
    const error = $('#loginError')
    btn.disabled = true
    try {
      await api('auth/login', Object.fromEntries(new FormData(form)))
      form.reset()
      await start()
    } catch (err) { error.textContent = err.message }
    finally { btn.disabled = false }
  }
}
function routes() {
  return [
    {key:'main', title:'运行概览', path:'/', cap:'dashboard.read'},
    {key:'run', title:'维护与审批', path:'/ops/runbooks', cap:'maintenance.read'},
    {key:'agent', title:'运维助手', path:'/ops/agent', cap:'agent.chat'},
  ].filter(r => allowed(r.cap))
}
function current() {
  const path = ['/desk','/ops','/nebula/'].includes(location.pathname) ? '/' : location.pathname
  return routes().find(r => r.path === path)
}
function shell() {
  const page = current()
  const nav = routes().map(r => '<a href="' + r.path + '" data-route ' +
    (page === undefined || page.key !== r.key ? '' : 'aria-current="page"') + '>' + icon(r.key) + r.title + '</a>').join('')
  root.innerHTML = '<div class="shell"><aside>' + mark +
    '<nav aria-label="控制台">' + nav + '</nav><div class="subtle brandFoot">Community 1.0 RC1</div></aside>' +
    '<div class="workspace"><header><h1>' + (page?.title || '访问受限') + '</h1><div class="actions">' +
    '<span class="identity"><b>' + esc(user.name) + '</b><small>' + esc(user.role) + '</small></span>' +
    '<button class="quiet" data-action="refresh" aria-label="刷新" title="刷新">' + icon('refresh') + '</button>' +
    '<button class="quiet" data-action="exit" aria-label="退出" title="退出">' + icon('exit') + '</button></div></header>' +
    '<main id="content" tabindex="-1"><div class="empty" role="status">正在读取实例数据…</div></main></div></div>'
}
function metrics(data) {
  if (!data.permissions.metrics) return '<p class="empty">当前角色仅可查看总体状态。详细指标需历史指标权限。</p>'
  const rows = series54(data,'local',hours)
  const node = data.nodes?.local
  const bars = fields.map((label,i) => {
    const value = node?.state === 'fresh' ? [node.cpu,node.memory,node.disk][i] : null
    return '<div><span><i class="series' + i + '"></i>' + label + '</span><strong>' + fmt(value) + '</strong></div>'
  }).join('')
  return '<article class="trace"><h2>' + icon('graph') + '本机资源</h2><div class="metrics">' + bars + '</div>' +
         resources54(rows, data.server, hours) + '</article>'
}
function showMain(data) {
  const now = data.server/1000
  const summary = '<div class="summary"><div><small>本机实例</small><h2>' + badge(data.state) +
    '</h2></div><span>最近采样 <b>' + localTime(data.sample_at,'未采集') + '</b></span></div>'
  const alerts = data.rules?.map(r => '<li><b>'+ esc(r.severity === 'CRITICAL' ? '严重' : '提示') + '</b>' +
      esc(r.message) + '</li>').join('')
  const notice = data.rules ? '<article class="issues"><h2>' + icon('bell') + '需关注的事项</h2>' +
    (data.freshness !== 'FRESH' ? '<p class="empty">采样过期，请刷新后核实。</p>' : alerts ?
      '<ul>'+ alerts + '</ul>' : '<p class="empty">当前采样未触发告警规则。</p>') +
    (allowed('maintenance.read') ? '<a data-route href="/ops/runbooks">查看维护任务 →</a>' : '') + '</article>' : ''
  let block = ''
  if (data.overview) {
    block = operations({overview:overview(data.overview, now),
      tasks:data.tasks ? tasks(data.tasks) : {error:'无任务权限'},
      history:data.history ? parseHistory(data.history) : {error:'无告警权限'}},icon)
  }
  const hosts = view.reports?.hosts || []
  const reports = !hosts.length ? '' : '<article class="reports"><h2>' + icon('ops') +
    '授权主机上报</h2>' + hosts.map(h => '<div class="opitem"><div><b>' + esc(h.display_name || h.host_id) +
    '</b><small>最近收到 ' + localShort(h.last_seen) + ' · 评级 ' +
    esc(h.last_scan_ok && h.online ? h.grade : '未知') + '</small></div>' +
    (!h.online ? badge('STALE') : h.last_scan_ok ? '<span>已收到</span>' : badge('UNKNOWN')) +
    '</div>').join('') + '</article>'
  return summary + '<div class="mainGrid">' + metrics(data) + notice + '</div>' + reports + block
}
const taskTitle = id => view?.books.find(b=>b.runbook_id===id)?.title || id
function taskItem(t) {
  const decision = t.status === 'AWAITING_APPROVAL' && user.role === 'OWNER' && allowed('maintenance.approve')
  const attr = ' data-id="' + esc(t.task_id) + '"'
  return '<li class="taskRow"><div class="taskMeta"><b>' + esc(taskTitle(t.runbook_id)) + '</b>' + badge(t.approval_status === 'REJECTED' ? 'REJECTED' : t.status) +
      '<small>' + localShort(t.created_at) + ' · ' + t.steps_ok + '/' + t.steps_total + ' 步' +
      (t.error_code && t.approval_status !== 'REJECTED' ? ' · ' + esc(t.error_code) : '') + '</small></div><div class="buttons">' +
      (decision ? '<button data-action="deny"' + attr + '>拒绝</button><button data-action="allow" class="primary"' + attr + '>审批</button>' : '') +
      '<button data-action="details"' + attr + '>步骤</button></div></li>'
}
function showRun(data) {
  const books = view.books.map(b => {
    const enabled = b.allowed && allowed(b.read_only ? 'maintenance.diagnose' :
      b.runbook_id === 'secure_backup' ? 'maintenance.backup' : 'maintenance.execute')
    const isRepair = b.runbook_id === 'policy_recovery'
    const reason = !enabled ? '权限不足' : isRepair && !data.policy.repairable ?
      (data.policy.valid ? '策略有效' : '修复未启用或需人工处理') : ''
    const desc = b.read_only ? '只读诊断' : 'OWNER 审批'
    return '<li class="book"><div><b>' + esc(b.title) + '</b><p>' + esc(b.description) + '</p>' +
      '<small>本机 · ' + desc + (reason ? ' · '+reason : '') + '</small></div>' +
      '<button data-action="create" data-id="' + esc(b.runbook_id) + '" ' + (reason ? 'disabled' : '') + '>' +
      (b.read_only ? '运行' : '提请审批') + '</button></li>'
  }).join('')
  const status = data.policy.valid === null ? 'UNKNOWN' : data.policy.valid ? 'OK' : 'FAIL'
  const askModel = data.finding && user.role === 'OWNER' && allowed('agent.chat') ?
    '<button data-action="advise">请求模型建议</button>' : ''
  return '<div class="summary"><div><small>本机采样策略</small><h2>' + badge(status) +
    esc(data.policy.message) + '</h2></div>' + askModel + '</div><p id="advisory" class="answer" hidden></p>' +
    '<div class="runGrid"><article><h2>' + icon('task') + '维护任务</h2><ul>' +
    (view.tasks.map(taskItem).join('') || '<li class="empty">暂无任务。提交后可在这里查看审批和执行结果。</li>') +
    '</ul><div id="detail" hidden></div></article><article><h2>' + icon('run') + '操作手册</h2><ul>' + books + '</ul></article></div>'
}
function showAgent() {
  const ready = view.agent.ok
  return '<div class="agent"><article><h2>' + icon('agent') + '只读运维助手</h2>' +
    '<p>' + (ready ? '消息与授权范围内的工具结果将发往已配置的模型。建议需结合采样证据核实。' :
      '模型未就绪。仍可通过维护页执行有权限的本地诊断。') + '</p>' +
    '<form id="chat"><label>运维问题<textarea name="message" rows="4" maxlength="2000" required ' + (!ready ? 'disabled' : '') +
    '></textarea></label><button class="primary" ' + (!ready || runId ? 'disabled' : '') + '>发送问题</button></form>' +
    '<div class="answer" role="status" id="answer">' + esc(lastAnswer) + '</div></article>' +
    '<article><h2>可选集成</h2><p>推理服务 ' + badge(ready?'OK':'UNAVAILABLE') + '</p><p>知识库文档 ' +
    esc(view.agent.knowledge?.documents ?? '—') + '</p>' +
    (user.role === 'OWNER' && allowed('agent.knowledge.read') ? '<button data-action="index">重建文档索引</button>' : '') +
    '</article></div>'
}
async function refresh(quiet=false) {
  const serial = ++epoch
  const page = current()
  clearInterval(interval)
  const target = $('#content')
  if (!user || !target) return
  if (!page) { target.innerHTML = '<div class="empty">当前账户无权打开该页面。</div>'; return }
  target.setAttribute('aria-busy','true')
  try {
    const meta = await api('session-meta')
    if (serial !== epoch) return
    if (JSON.stringify(meta.capabilities) !== JSON.stringify(user.capabilities) || meta.role !== user.role) {
      user = meta
      shell()
      return refresh()
    }
    user = meta
    const data = await api('dashboard')
    const result = {data}
    if (page.key === 'main' && allowed('security.read')) result.reports = await api('security/overview')
    if (page.key === 'run') {
      const [books, recent] = await Promise.all([api('maintenance/runbooks'), api('maintenance/tasks')])
      result.books = books.runbooks
      result.tasks = recent.tasks
    }
    if (page.key === 'agent') result.agent = await api('agent/status')
    if (serial !== epoch) return
    view = result
    const html = page.key === 'main' ? showMain(data) : page.key === 'run' ? showRun(data) : showAgent()
    setHtml(target,html)
    if (!quiet) note()
    if (result.tasks?.some(t=>['PRECHECK','QUEUED','RUNNING','ROLLING_BACK','VERIFYING'].includes(t.status))) {
      interval = setTimeout(() => refresh(true),1700)
    } else if (page.key === 'main') {
      interval = setTimeout(() => refresh(true),Math.max(15,data.sample_interval)*1000)
    }
  } catch (e) {
    if (serial === epoch) {
      target._vxHtml = null
      target.innerHTML = '<p class="empty">无法读取最新数据。请使用右上角刷新重试。</p>'
      note(e.message)
    }
  } finally { if (serial === epoch) target.removeAttribute('aria-busy') }
}
function navigate() {
  if (!user) return
  shell()
  note()
  refresh()
}
async function act(btn) {
  const {action,id} = btn.dataset
  if (action === 'refresh') return refresh()
  if (action === 'exit') { await api('auth/logout',{});login();return }
  if (action === 'index') {
    await api('agent/knowledge/reindex',{})
    await refresh()
    return note('已重新读取项目文档')
  }
  if (action === 'advise') {
    if (!await ask('请求模型建议','只发送本机策略异常摘要。已配置的模型可能计费，模型没有审批权。','请求建议')) return
    const {advisory:a} = await api('ops/decision',{confirm:true})
    const el = $('#advisory')
    if (el) { el.hidden=false;el.textContent=[a.label,a.classification,a.risk_label,a.detail].filter(Boolean).join(' · ') }
    return
  }
  if (action === 'details') {
    const {task:t} = await api('maintenance/tasks/'+encodeURIComponent(id))
    const el = $('#detail')
    if (el) {
      el.hidden=false
      el.innerHTML = '<h3>' + esc(taskTitle(t.runbook_id)) + ' · ' + esc(t.task_id.slice(-8)) + '</h3>' +
        t.steps.map(s=>'<p>' + esc(s.name) + badge(s.status) + '</p>').join('') +
        (t.error_code && t.approval_status !== 'REJECTED' ? '<p class="error">'+esc(t.error_code)+'</p>' : '')
      el.scrollIntoView({block:'nearest'})
    }
    return
  }
  if (action === 'create') {
    const b = view.books.find(x=>x.runbook_id === id)
    const params = id === 'policy_recovery' ? {digest:view.data.policy.digest} : {}
    if (!b.read_only && !await ask('申请' + b.title,'本机 · OWNER 审批。' + b.description +
          (id==='secure_backup'?'备份含敏感运行状态，仅保存在数据目录。失败时清理本次残留。':''),'提交申请')) return
    await api('maintenance/tasks',{runbook_id:id,params,idempotency_key:crypto.randomUUID()})
  } else if (action === 'allow' || action === 'deny') {
    const t = view.tasks.find(t=>t.task_id===id)
    const b = view.books.find(b=>b.runbook_id===t.runbook_id)
    const yes = action === 'allow'
    const label = yes ? '批准执行' : '拒绝执行'
    const rollback = t.runbook_id === 'secure_backup' ? ' 写入本机备份，失败时清理本次残留。' : ''
    if (!await ask(label + ' · ' + b.title,'OWNER · 本机 · ' + id.slice(-8) + '。' +
       (yes ? b.description + rollback : '拒绝后不会执行，需重新申请。'),label)) return
    await api('maintenance/tasks/'+encodeURIComponent(id)+'/approve',{approve:yes})
  }
  await refresh()
}
root.addEventListener('click',async e=>{
  const link = e.target.closest('a[data-route]')
  if (link) { e.preventDefault();history.pushState({},'',link.pathname);navigate();return }
  const button = e.target.closest('button')
  if (!button || button.disabled || pending) return
  if (button.dataset.cf?.startsWith('range:')) {
    hours = Number(button.dataset.cf.split(':')[1])
    setHtml($('#content'), showMain(view.data))
    return
  }
  if (!button.dataset.action) return
  pending = button.disabled = true
  try { await act(button) } catch (err) { note(err.message) }
  finally { pending = button.disabled = false }
})
root.addEventListener('submit',async e=>{
  if (e.target.id !== 'chat') return
  e.preventDefault()
  if (runId) return
  const message = e.target.elements.message.value.trim()
  if (!message || !await ask('发送给已配置的模型','仅发送不含凭据的问题。模型服务可能计费，当前为只读模式。','发送')) return
  const display = value => { lastAnswer = value; if ($('#answer')) $('#answer').textContent = value }
  try {
    const {run} = await api('agent/chat',{message,mode:'readonly',session_id:chatSession})
    runId = run.run_id
    chatSession = run.session_id
    display('已提交，等待模型返回…')
    const id = runId
    while (id === runId && user) {
      const r = await api('agent/runs/'+encodeURIComponent(id))
      if (runId !== id) return
      display(r.content || r.error_code || statuses[r.status] || '正在处理')
      if (!['QUEUED','RUNNING'].includes(r.status)) break
      await new Promise(resolve=>setTimeout(resolve,1000))
    }
  } catch (err) { note(err.message) }
  finally { runId=null; const b=$('#chat button'); if (b && view?.agent?.ok) b.disabled=false }
})
window.addEventListener('popstate',navigate)
async function start() {
  try { user = await api('session-meta'); navigate() }
  catch (error) { if (!$('#login')) {login();note('无法连接服务，登录时将重试。')} }
}
start()
