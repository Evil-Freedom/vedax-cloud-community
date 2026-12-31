"""本实例的采样、Finding、审批后恢复与异常中断保护。"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
from pathlib import Path

from community_identity import db
import vedax_ops_decision as decision
import vedax_ops_findings as findings

DEFAULTS = {'cpu': 95, 'mem': 90, 'disk': 90}
REFERENCE = (json.dumps(DEFAULTS, sort_keys=True) + '\n').encode()
_cpu_lock = threading.Lock()
_previous_cpu = None


@contextlib.contextmanager
def read(path):
    url = Path(path).resolve().as_uri() + '?mode=ro'
    with contextlib.closing(sqlite3.connect(url, uri=True, timeout=5)) as con:
        con.row_factory = sqlite3.Row
        yield con


def readiness(path):
    try:
        with read(path) as con:
            owner = con.execute("SELECT COUNT(*) FROM user_roles WHERE role='OWNER' AND banned=0").fetchone()[0]
            valid = con.execute("SELECT COUNT(*) FROM vc_migrations").fetchone()[0]
        if owner == 1 and valid:
            return 200, {'ok': True, 'version': '1.0.0-rc.1'}
    except sqlite3.Error:
        pass
    return 503, {'ok': False, 'code': 'not_ready'}


def worker_state(path):
    with read(path) as con:
        row = con.execute("SELECT expires_at FROM maint_leases WHERE lease_name='maintenance_worker'").fetchone()
    return ('active' if row[0] > time.time() else 'inactive') if row else 'unknown'


def _usage():
    if os.name == 'nt':
        import ctypes as ct
        kernel = ct.WinDLL('kernel32', use_last_error=True)
        ticks = [ct.c_uint64() for _ in range(3)]
        class Memory(ct.Structure):
            _fields_ = [('size', ct.c_uint32), ('load', ct.c_uint32), ('info', ct.c_uint64*7)]
        memory = Memory()
        memory.size = ct.sizeof(memory)
        if not kernel.GetSystemTimes(*(ct.byref(i) for i in ticks)) or not kernel.GlobalMemoryStatusEx(ct.byref(memory)):
            raise OSError('Windows counter unavailable')
        idle, system, user = (v.value for v in ticks)
        return idle, system+user, float(memory.load)
    with open('/proc/stat', encoding='ascii') as f:
        ticks = [int(n) for n in f.readline().split()[1:9]]
    with open('/proc/meminfo', encoding='ascii') as f:
        memory = {line.split(':')[0]: int(line.split()[1]) for line in f if ':' in line}
    return ticks[3]+ticks[4], sum(ticks), 100*(1-memory['MemAvailable']/memory['MemTotal'])


def resources(home):
    global _previous_cpu
    cpu = mem = disk = None
    try:
        usage = shutil.disk_usage(home)
        disk = round(usage.used * 100 / usage.total, 1)
    except (OSError, ZeroDivisionError):
        pass
    try:
        with _cpu_lock:
            idle, total, mem = _usage()
            last, _previous_cpu = _previous_cpu, (idle, total)
            if last and total > last[1] and idle >= last[0]:
                cpu = round(100 * max(0.0, 1 - (idle-last[0])/(total-last[1])), 1)
            mem = round(mem, 1)
    except (KeyError, ValueError, IndexError, OSError, ZeroDivisionError):
        pass
    return {'cpu_pct': cpu, 'mem_pct': mem, 'disk_pct': disk}


class RepairRefused(Exception):
    """拒绝越界、过期或状态不明的请求。"""


def sha(b):
    return hashlib.sha256(b).hexdigest()


def _regular(path, limit=4096):
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1 or path.stat().st_size > limit:
        raise RepairRefused('只接受本实例的小型普通配置文件')
    with path.open('rb') as f:
        content = f.read(limit + 1)
    if len(content) > limit:
        raise RepairRefused('内容超限')
    return content


def _store(path, data, *, create=False):
    if path.is_symlink() or path.parent.is_symlink():
        raise RepairRefused('拒绝链接')
    if create:
        with path.open('xb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.vc-', delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def initialize_policy(home):
    if not (home / 'monitor.json').exists():
        _store(home / 'monitor.json', REFERENCE, create=True)


def policy_status(home):
    out = {'valid': None, 'message': '策略不可读，使用默认阈值', 'effective': DEFAULTS,
           'repairable': False, 'digest': ''}
    try:
        raw = _regular(home / 'monitor.json')
    except (OSError, RepairRefused):
        return out
    out['digest'] = sha(raw)
    try:
        p = json.loads(raw)
        valid = (isinstance(p, dict) and set(p) == set(DEFAULTS)
                 and all(type(n) is int and 1 <= n <= 100 for n in p.values()))
    except (ValueError, RecursionError):
        valid = False
    if valid:
        out.update(valid=True, message='监控阈值有效', effective=p)
    else:
        out.update(valid=False, message='阈值格式异常，临时使用默认值',
                   repairable=os.getenv('VC_ALLOW_REPAIR') == '1' and not (home / 'repair.pending').exists())
    return out


def verify_policy(home):
    return _regular(home / 'monitor.json') == REFERENCE and policy_status(home)['valid']


def repair_step(home, task, digest, name, ctx):
    """步骤都使用本地推导的文件名。来自 HTTP 的参数只有待审批文件摘要。"""
    target = home / 'monitor.json'
    pending = home / 'repair.pending'
    uid = task['task_id']
    if not uid or not all(c in '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-' for c in uid):
        raise RepairRefused('无效标识')
    folder = home / 'recovery'
    if folder.is_symlink() or folder.resolve().parent != home:
        raise RepairRefused('恢复目录异常')
    backup = folder / (uid + '.before')
    if name == 'verify':
        if not verify_policy(home):
            raise RuntimeError('policy verification failed')
        return {'verified': True, 'sha256': sha(REFERENCE)}
    status = policy_status(home)
    if not status['repairable'] or status['digest'] != digest:
        raise RepairRefused('审批内容已变化或修复已被禁用')
    if name == 'preflight':
        return {'before': digest, 'after': sha(REFERENCE)}
    if name == 'backup':
        folder.mkdir(mode=0o700, exist_ok=True)
        _store(backup, _regular(target), create=True)
        if sha(_regular(backup)) != digest:
            raise RepairRefused('备份校验失败')
        return {'verified': True, 'sha256': digest}
    if name != 'apply' or sha(_regular(backup)) != digest:
        raise RepairRefused('缺少可验证的备份')
    # 执行时再核对授权、单一消费者租约、任务归属和有效期。
    with read(home / 'state.sqlite3') as con:
        state = con.execute("""SELECT 1 FROM maint_tasks t JOIN user_roles r ON t.approved_by=r.user_id
            JOIN maint_leases l ON l.owner_id=t.lease_owner
            WHERE t.task_id=? AND t.status='RUNNING' AND t.lease_owner=? AND r.role='OWNER' AND r.banned=0
            AND t.approved_by=t.requested_by AND l.lease_name='maintenance_worker'
            AND MIN(t.lease_expires_at,t.approval_expires_at,l.expires_at)>?""",
                            (uid, task['lease_owner'], time.time())).fetchone()
    if not state or sha(_regular(target)) != digest:
        raise RepairRefused('任务过期或原文件已变化')
    marker = {'task': uid, 'before': digest}
    _store(pending, json.dumps(marker).encode(), create=True)
    ctx.update(marker, applied=True)
    _store(target, REFERENCE)
    return {'applied': True}


def restore_policy(home, ctx):
    old = _regular(home / 'recovery' / (ctx['task'] + '.before'))
    target = home / 'monitor.json'
    if sha(old) != ctx['before'] or _regular(target) not in (REFERENCE, old):
        raise RepairRefused('检测到外部变更，禁止覆盖')
    _store(target, old)
    if _regular(target) != old:
        raise RepairRefused('回滚校验失败')


def settle(home):
    """提交后封存标记。失去租约的中断写入只还原，不重放。"""
    pending = home / 'repair.pending'
    if not pending.exists():
        return
    m = json.loads(_regular(pending))
    with db(home / 'state.sqlite3', write=True) as con:
        row = con.execute("SELECT status,lease_expires_at,runbook_id,params_json FROM maint_tasks WHERE task_id=?",
                          (m['task'],)).fetchone()
        if (not row or row['runbook_id'] != 'policy_recovery'
                or json.loads(row['params_json'])['digest'] != m['before']):
            raise RepairRefused('待恢复任务与审批记录不一致')
        if row[0] == 'BLOCKED':
            return
        if row[0] not in ('SUCCEEDED', 'ROLLED_BACK'):
            if row[1] and row[1] > time.time():
                return
            try:
                restore_policy(home, m)
                status = 'ROLLED_BACK'
            except (RepairRefused, OSError):
                status = 'BLOCKED'
            con.execute("""UPDATE maint_tasks SET status=?, finished_at=?, updated_at=?,
                error_code='interrupted_write',rollback_status=? WHERE task_id=?""",
                        (status,time.time(),time.time(),'FAILED' if status == 'BLOCKED' else status,m['task']))
            if status == 'BLOCKED':
                return
    os.replace(pending, home / 'recovery' / (m['task'] + '.closed'))


def sample(service):
    """本地只读采样。缺失指标留空，写入有界历史。"""
    import vedax_maintenance
    vedax_maintenance.invalidate_maintenance_caches()
    health = service.health(None)
    r = health['resources']
    now = time.time()
    ts = int(now * 1000)
    policy = policy_status(service.probe.home)
    rules = {v['rule_id']: v for v in health['rules']}
    if policy['valid'] is None:
        rules['unreadable_policy'] = {'severity':'WARNING', 'action':'manual', 'message':policy['message']}
    with db(service.db_path, write=True) as con:
        con.execute('INSERT OR REPLACE INTO vc_samples VALUES(?,?,?,?,?,?,?)',
                    (ts, r.get('cpu_pct'), r.get('mem_pct'), r.get('disk_pct'), policy['valid'],
                     health['overall'], json.dumps(rules, ensure_ascii=False)))
        con.execute('DELETE FROM vc_samples WHERE at<?', (ts - 86_400_000,))
        for name, rule in rules.items():
            con.execute("""INSERT INTO vc_events(kind,first_seen,last_seen,severity) VALUES(?,?,?,?)
                        ON CONFLICT(kind) WHERE recovered IS NULL DO UPDATE SET last_seen=excluded.last_seen""",
                        (name, now, now, rule['severity']))
        states = {c['id']:c['status'] for c in health['checks']}
        checks = {'invalid_policy':'policy:valid', 'unreadable_policy':'policy:valid',
                  'resource_mem':'res:mem', 'resource_cpu':'res:cpu', 'resource_disk':'res:disk',
                  'service_down:monitor':'service:monitor', 'backup_overdue':'backup:fresh',
                  'api_unhealthy':'api:health', 'db_integrity_failed':'db:integrity'}
        for name, key in checks.items():
            if name not in rules and states.get(key) == 'OK':
                con.execute('UPDATE vc_events SET recovered=? WHERE kind=? AND recovered IS NULL', (now,name))
        con.execute('DELETE FROM vc_events WHERE recovered IS NOT NULL AND recovered<?', (now-30*86400,))
    return health


def inspect_policy(home):
    status = policy_status(home)
    if status['valid'] is True:
        return None
    issue = findings.Finding(
        finding_id=findings.make_id('local','config','monitor','policy'),
        host='local', category='config', component='monitor',
        status=findings.UNKNOWN if status['valid'] is None else findings.VULNERABLE,
        source='config', evidence=status['message'], severity='medium',
        remediable=status['repairable'], suggested_action='policy_recovery' if status['repairable'] else 'manual')
    return issue.as_dict()


def advise(home):
    """显式请求才发起推断，模型只能给建议，不能签发任务或审批。"""
    import vedax_llm
    issue = inspect_policy(home)
    if not issue or issue['status'] == findings.UNKNOWN:
        return decision.unavailable_advisory('无可核实的异常')
    if os.getenv('VC_ENABLE_AI') != '1' or not vedax_llm.providers():
        return decision.unavailable_advisory('未配置模型，可依据本地规则诊断', finding_id=issue['finding_id'])
    payload = decision.build_request(issue)
    reply = vedax_llm.chat([
        {'role':'system','content':'Return one JSON object with an answers object keyed by question id. Use only supplied evidence.'},
        {'role':'user','content':json.dumps({'state':payload['state'], 'questions':payload['questions']})}],
        response_format={'type':'json_object'}, timeout=25)
    if not reply.get('ok'):
        return decision.unavailable_advisory('模型未返回有效应答', finding_id=issue['finding_id'])
    try:
        result = json.loads(reply['content'])
        if not isinstance(result, dict) or not isinstance(result.get('answers'),dict):
            raise ValueError()
        result = {'answers':result['answers'], 'model':reply.get('model',''), 'usage':reply.get('usage',{})}
        checked = decision.assess(issue, result, questions=payload['questions'])
        return decision.advisory_for_ui(checked)
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError):
        return decision.unavailable_advisory('应答格式未通过核验', finding_id=issue['finding_id'])
