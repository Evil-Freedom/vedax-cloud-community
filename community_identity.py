"""本地身份和会话。复用 StateStore 的角色、撤销代际与权限迁移。"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

import vedax_capabilities as caps
import vedax_state
from vedax_sqlite import open_sqlite

ITERATIONS = 600_000
SCHEMA = (
    (
        """CREATE TABLE vc_users(
        uid INTEGER PRIMARY KEY REFERENCES user_roles(user_id), login TEXT UNIQUE NOT NULL,
        salt BLOB NOT NULL, verifier BLOB NOT NULL, iterations INTEGER NOT NULL)""",
        """CREATE UNIQUE INDEX vc_only_owner ON user_roles(role) WHERE role='OWNER'""",
        """CREATE TABLE vc_sessions(
        digest TEXT PRIMARY KEY, uid INTEGER NOT NULL REFERENCES vc_users(uid),
        issued REAL NOT NULL, expires REAL NOT NULL, generation INTEGER NOT NULL,
        csrf TEXT NOT NULL)""",
        """CREATE INDEX vc_expiry ON vc_sessions(expires)""",
    ),
    (
        """CREATE TABLE vc_samples(
        at INTEGER PRIMARY KEY, cpu REAL, mem REAL, disk REAL, policy_ok INTEGER,
        state TEXT NOT NULL, rules TEXT NOT NULL)""",
        """CREATE TABLE vc_events(
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, first_seen REAL NOT NULL,
        last_seen REAL NOT NULL, recovered REAL, severity TEXT NOT NULL)""",
        """CREATE UNIQUE INDEX vc_active_events ON vc_events(kind) WHERE recovered IS NULL""",
        """CREATE TABLE vc_approvals(
        code TEXT PRIMARY KEY, task TEXT UNIQUE NOT NULL, issued REAL NOT NULL,
        used REAL, FOREIGN KEY(task) REFERENCES maint_tasks(task_id))""",
        """CREATE TABLE vc_attempts(
        account TEXT PRIMARY KEY, first_at REAL NOT NULL, count INTEGER NOT NULL)""",
    ),
)


class Denied(Exception):
    def __init__(self, status, code, detail):
        self.status, self.code, self.detail = status, code, detail
        super().__init__(code)


@contextlib.contextmanager
def db(path, *, write=False):
    con = open_sqlite(str(path), synchronous='FULL', foreign_keys=True, chmod_600=True)
    try:
        with con:
            if write:
                con.execute('BEGIN IMMEDIATE')
            yield con
    finally:
        con.close()


def migrate(path):
    """每个版本以单个事务安装。拒绝降级或跳号。"""
    with db(path, write=True) as con:
        con.execute('CREATE TABLE IF NOT EXISTS vc_migrations(version INTEGER PRIMARY KEY, applied REAL NOT NULL)')
        versions = [r[0] for r in con.execute('SELECT version FROM vc_migrations ORDER BY version')]
        if versions != list(range(1, len(versions) + 1)) or len(versions) > len(SCHEMA):
            raise ValueError('存储版本异常，请检查程序与数据是否匹配')
        for i, statements in enumerate(SCHEMA[len(versions):], len(versions)+1):
            for sql in statements:
                con.execute(sql)
            con.execute('INSERT INTO vc_migrations VALUES(?, ?)', (i, time.time()))


def setup(cfg, *, create=False):
    from vedax_maintenance import MaintenanceService
    from community_monitor import initialize_policy
    tag = cfg.home / '.community-instance'
    if create and not cfg.home.exists():
        cfg.home.mkdir(mode=0o700, parents=True)
    if not cfg.home.is_dir():
        raise ValueError('实例未初始化，请先运行 init')
    if os.name == 'posix' and cfg.home.stat().st_mode & 0o077:
        raise ValueError('数据目录仅限运行账户访问，请设为 700')
    if create and not tag.exists():
        if any(cfg.home.iterdir()):
            raise ValueError('首次初始化需要独立空目录')
        with tag.open('x', encoding='ascii') as f:
            f.write('community-1\n')
    if tag.is_symlink() or not tag.is_file() or tag.read_bytes().strip() != b'community-1':
        raise ValueError('无法识别此实例的数据目录')
    if not create and not Path(cfg.state).is_file():
        raise ValueError('未找到本实例状态库')
    for n in ('state.sqlite3','knowledge.sqlite3','agent.sqlite3','security.sqlite3','mcp-devices.sqlite3','backups','recovery','agent-profile'):
        p = cfg.home / n
        if p.is_symlink() or p.resolve().parent != cfg.home or (p.is_file() and p.stat().st_nlink != 1):
            raise ValueError('数据目录中不允许链接')
    store = vedax_state.StateStore(cfg.state)
    store.ensure_initialized()
    service = MaintenanceService(cfg.state)
    migrate(cfg.state)
    if create and caps.resolve_owner_id() is None:
        initialize_policy(cfg.home)
    if not create and caps.resolve_owner_id() is None:
        raise ValueError('OWNER 尚未初始化')
    return store, service


def canonical(login):
    if not isinstance(login, str) or not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]{2,47}', login):
        raise ValueError('用户名须为 3–48 位，以英文字母开头')
    return login.lower()


def derive(raw, salt, rounds):
    return hashlib.pbkdf2_hmac('sha256', raw.encode('utf-8'), salt, rounds)


def add_user(cfg, login, password, role):
    login = canonical(login)
    if not 14 <= len(password) <= 256 or not password.strip() or login in password.lower():
        raise ValueError('口令须为 14–256 位，不得包含用户名')
    if role not in ('OWNER', 'ADMIN', 'VIEWER'):
        raise ValueError('不支持的角色')
    salt = secrets.token_bytes(24)
    key = derive(password, salt, ITERATIONS)
    uid = secrets.randbelow(2**48-1) + 1
    with db(cfg.state, write=True) as con:
        owner = con.execute("SELECT user_id FROM user_roles WHERE role='OWNER'").fetchone()
        if (owner is not None) == (role == 'OWNER'):
            raise ValueError('每个实例只能初始化一次，其他用户请由本机管理员创建')
        if con.execute('SELECT 1 FROM vc_users WHERE login=?', (login,)).fetchone():
            raise ValueError('用户名已存在')
        con.execute('INSERT INTO user_roles(user_id,role,username,updated_at,updated_by) VALUES(?,?,?,?,?)',
                    (uid, role, login, time.time(), owner[0] if owner else uid))
        con.execute('INSERT INTO vc_users VALUES (?,?,?,?,?)', (uid, login, salt, key, ITERATIONS))


def digest(value):
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def authenticate(cfg, store, login, password):
    try:
        account = canonical(login)
    except ValueError:
        account = ''
    if not isinstance(password, str) or len(password) > 256:
        password = ''
    now = time.time()
    with db(cfg.state, write=True) as con:
        con.execute('DELETE FROM vc_attempts WHERE first_at<?', (now-300,))
        row = con.execute('SELECT * FROM vc_users WHERE login=?', (account,)).fetchone()
        target = account if row else '*'
        for group, limit in (('all!', 60), (target, 8)):
            count = con.execute('SELECT count FROM vc_attempts WHERE account=?', (group,)).fetchone()
            if count and count[0] >= limit:
                raise Denied(429, 'rate_limited', '登录尝试过多，请稍后重试')
            con.execute('INSERT INTO vc_attempts VALUES(?,?,1) ON CONFLICT(account) DO UPDATE SET count=count+1',
                        (group, now))
    expected = row['verifier'] if row else bytes(32)
    test = derive(password, row['salt'] if row else bytes(24), row['iterations'] if row else ITERATIONS)
    if not hmac.compare_digest(test, expected) or not row:
        raise Denied(401, 'invalid_login', '用户名或口令不正确')
    uid = row['uid']
    role, blocked, _ = caps.live_role(cfg.state, uid)
    if blocked or role not in ('VIEWER', 'ADMIN', 'OWNER'):
        raise Denied(403, 'disabled', '账户不可用')
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    generation = store.get_user_revocation_gen(uid)
    with db(cfg.state, write=True) as con:
        con.execute('DELETE FROM vc_attempts WHERE account=?', (account,))
        con.execute("UPDATE vc_attempts SET count=MAX(count-1,0) WHERE account='all!'")
        con.execute('DELETE FROM vc_sessions WHERE expires<=?', (now,))
        con.execute('INSERT INTO vc_sessions VALUES(?,?,?,?,?,?)',
                    (digest(token), uid, now, now+cfg.lifetime, generation, csrf))
    return token


def context(cfg, store, token):
    if not re.fullmatch(r'[a-zA-Z0-9_-]{43}', token):
        raise Denied(401, 'no_session', '请先登录')
    jti = digest(token)
    with db(cfg.state) as con:
        row = con.execute('SELECT s.*,u.login FROM vc_sessions s JOIN vc_users u USING(uid) '
                          'WHERE digest=? AND expires>?', (jti, time.time())).fetchone()
    if not row or store.is_session_revoked(jti=jti, user_id=row['uid'], issued_at=row['issued'],
                                            revocation_gen=row['generation']):
        raise Denied(401, 'expired', '登录已过期')
    return live_context(cfg, row['uid']) | {
        'jti': jti, 'iat': row['issued'], 'exp': row['expires'], 'rev_gen': row['generation'],
        'csrf': row['csrf'], 'name': row['login'],
    }


def live_context(cfg, uid):
    current = caps.live_effective(cfg.state, uid)
    role = current['role']
    if current['blocked'] or role not in ('OWNER', 'ADMIN', 'VIEWER'):
        raise Denied(403, 'disabled', '权限已收回')
    scopes = ['dashboard.read']
    if role in ('OWNER', 'ADMIN'):
        scopes.append('dashboard.ops')
    if role == 'OWNER':
        scopes.append('owner.manage')
    return {'user_id': uid, 'role': role, 'scopes': scopes,
            'capabilities': sorted(current['capabilities']), 'capabilities_version': current['version'],
            'capabilities_fingerprint': current['fingerprint'], 'capabilities_expires_at': current.get('expires_at')}


def users_overview(cfg, owner):
    # Project local roles into the existing account list contract.
    out = dict(ok=True, owner_id=owner, admins_temporary=[], admins_permanent=[], viewers=[],
               banned=[], pending_requests=[], recent_audit=[])
    with db(cfg.state) as con:
        rows = con.execute('''SELECT r.user_id, r.username, r.role, r.banned, r.updated_at
                              FROM user_roles r JOIN vc_users u ON u.uid=r.user_id
                              WHERE r.user_id<>? ORDER BY r.updated_at DESC''', (owner,))
        for row in rows:
            item = {k:row[k] for k in ('user_id','username','role','updated_at')}
            if row['banned']:
                out['banned'].append(item)
            elif row['role'] == 'ADMIN':
                out['admins_permanent'].append(dict(item, grant_type='permanent', granted_at=row['updated_at']))
            elif row['role'] == 'VIEWER':
                out['viewers'].append(item)
    return out


def logout(cfg, store, ctx):
    store.revoke_jti(ctx['jti'], ctx['user_id'], 'vc1', ctx['exp'])
    with db(cfg.state, write=True) as con:
        con.execute('DELETE FROM vc_sessions WHERE digest=?', (ctx['jti'],))
