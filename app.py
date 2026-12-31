"""VedaX Cloud Community • 单实例回环 HTTP 服务与本地管理命令。"""
from __future__ import annotations

import argparse
import getpass
import hmac
import io
import json
import os
import secrets
import socket
import sqlite3
import sys
import threading
import time
from http.cookies import SimpleCookie, CookieError
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from community_config import configure
from community_identity import Denied
import community_identity as identity

PAGES = {'/', '/desk', '/nebula/', '/ops', '/ops/agent', '/ops/runbooks', '/ops/access'}
ASSETS = {
    '/assets/app.js':'text/javascript', '/assets/shared.js':'text/javascript',
    '/assets/ops.mjs':'text/javascript', '/assets/parts.js':'text/javascript',
    '/assets/trace54.js':'text/javascript', '/assets/style.css':'text/css',
}
MAX_BODY = 65536


def run_worker(app):
    import community_monitor as monitor
    import vedax_maintenance as maintenance
    import vedax_notify
    worker = maintenance.MaintenanceWorker(app.service)
    next_sample = 0
    while not app.stop.is_set():
        try:
            if app.service.acquire_worker_lease(worker.owner, ttl=90):
                monitor.settle(app.cfg.home)
                status = worker.run_once()
                if status:
                    monitor.settle(app.cfg.home)
                if status or time.monotonic() >= next_sample:
                    monitor.sample(app.service)
                    next_sample = time.monotonic() + app.cfg.interval
                if app.cfg.telegram:
                    with monitor.read(app.cfg.state) as con:
                        pending = con.execute("""SELECT task_id FROM maint_tasks t
                            WHERE status='AWAITING_APPROVAL' AND approval_expires_at>?
                            AND NOT EXISTS (SELECT 1 FROM vc_approvals a WHERE a.task=t.task_id)
                            ORDER BY created_at LIMIT 1""", (time.time(),)).fetchone()
                    if pending and not vedax_notify.announce(app.cfg, pending[0]):
                        print('Telegram delivery not confirmed. Review in console.', flush=True)
                app.ready.set()
        except Exception as exc:
            print('worker:', type(exc).__name__, file=sys.stderr, flush=True)
        app.stop.wait(0.75)
    with identity.db(app.cfg.state, write=True) as con:
        con.execute("UPDATE maint_leases SET expires_at=0 WHERE owner_id=?", (worker.owner,))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != 'nt'

    def __init__(self, cfg, store, service):
        import vedax_agent
        self.address_family = socket.AF_INET6 if cfg.bind == '::1' else socket.AF_INET
        self.cfg = cfg
        self.store, self.service = store, service
        self.stop, self.ready = threading.Event(), threading.Event()
        self.capacity = threading.BoundedSemaphore(24)
        from community_monitor import resources
        resources(cfg.home)
        self.agent = vedax_agent.AgentRuntime(state_db_path=cfg.state, service=service)
        self.decisions = threading.Lock()
        self.last_decision = -30
        super().__init__((cfg.bind, cfg.port), Handler)

    def process_request(self, connection, address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(connection)
            return
        try:
            super().process_request(connection, address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.capacity.release()

    def handle_error(self, request, client_address):
        print('request error:', sys.exc_info()[0].__name__, file=sys.stderr, flush=True)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate')
    return obj


def _invalid(_):
    raise ValueError('invalid number')


def public_result(obj):
    """Never expose worker identities, retry keys or raw task log columns."""
    if isinstance(obj, dict):
        return {k:public_result(v) for k, v in obj.items()
                if k not in ('lease_owner', 'idempotency_key', 'log_json', 'result_json')}
    if isinstance(obj, (list, tuple)):
        return [public_result(x) for x in obj]
    return obj


class Handler(BaseHTTPRequestHandler):
    server_version = 'Community'
    sys_version = ''
    timeout = 12
    protocol_version = 'HTTP/1.0'

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self._json(code, {'ok':False, 'code':'http_error'})

    def end_headers(self):
        self.send_header('Content-Security-Policy',
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'")
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        super().end_headers()

    def respond(self, code, data, mime, cookie=None):
        self.send_response(code)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length',str(len(data)))
        if cookie is not None:
            cfg = self.server.cfg
            flags = '; Secure' if cfg.secure else ''
            age = cfg.lifetime if cookie else 0
            self.send_header('Set-Cookie',f'{cfg.cookie_name}={cookie}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict{flags}')
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, data, cookie=None):
        wire = json.dumps(public_result(data), ensure_ascii=False, allow_nan=False, separators=(',',':')).encode()
        self.respond(code, wire, 'application/json', cookie)

    def do_GET(self):
        self.route(False)

    def do_POST(self):
        self.route(True)

    def route(self, post):
        try:
            self.dispatch(post)
        except Denied as err:
            self._json(err.status, {'ok':False, 'code':err.code, 'error':err.detail})
        except (ValueError, TypeError, CookieError, UnicodeError, RecursionError, OverflowError):
            self._json(400, {'ok':False, 'code':'bad_request', 'error':'请求参数不正确'})
        except (OSError, sqlite3.Error) as err:
            self._json(503, {'ok':False,'code':'unavailable','error':type(err).__name__})
        except Exception as err:
            print('handler:', type(err).__name__, file=sys.stderr, flush=True)
            self._json(500, {'ok':False,'code':'server_error'})

    def single(self, key):
        values = self.headers.get_all(key, [])
        if len(values) > 1:
            raise ValueError('ambiguous headers')
        return values[0] if values else ''

    def payload(self, limit=MAX_BODY):
        self.single('Content-Type')
        if self.headers.get_content_type() != 'application/json':
            raise Denied(415, 'json_required', '仅接受 JSON')
        length = self.single('Content-Length')
        if not length.isdecimal() or not 0 < int(length) <= limit:
            raise Denied(413, 'body_size', '报文大小无效')
        wire = self.rfile.read(int(length))
        if len(wire) != int(length):
            raise ValueError()
        value = json.loads(wire.decode(), object_pairs_hook=_unique, parse_constant=_invalid)
        if not isinstance(value, dict):
            raise ValueError()
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode('utf8')
        # 让原服务的处理器继续执行其各自的报文限制。
        self.rfile = io.BytesIO(wire)
        return value

    def dispatch(self, post):
        import community_monitor as monitor
        import community_summary as summary
        import vedax_capabilities_api, vedax_agent_api, vedax_maintenance, vedax_notify
        app = self.server
        cfg = app.cfg
        dest = urlsplit(self.path)
        if (self.single('Host') != urlsplit(cfg.origin).netloc or 'Transfer-Encoding' in self.headers
                or not self.path.startswith('/') or dest.netloc or dest.scheme or dest.fragment):
            raise Denied(403,'host_forbidden','请求目标不符')
        path = dest.path
        if post and path == '/api/security/agent/report':
            import vedax_security_api
            return self._json(200, vedax_security_api.receive(self))
        if post and path == '/api/telegram/webhook':
            secret = self.single('X-Telegram-Bot-Api-Secret-Token')
            try:
                response = vedax_notify.consume(cfg, app.service, secret, self.payload())
            except vedax_maintenance.MaintenanceError as exc:
                raise Denied(exc.http_status,exc.code,exc.message) from None
            return self._json(200, response)
        origin = self.single('Origin')
        if ((post or origin) and origin != cfg.origin) or self.single('Sec-Fetch-Site') in ('cross-site','same-site'):
            raise Denied(403,'origin_forbidden','仅接受同源请求')
        if not post:
            if path in PAGES or path in ASSETS:
                f = ROOT / 'web' / ('index.html' if path in PAGES else path.split('/')[-1])
                if f.is_symlink() or f.resolve().parent != ROOT / 'web':
                    raise Denied(404,'missing','资源不存在')
                return self.respond(200, f.read_bytes(), ASSETS.get(path,'text/html'))
            if path == '/api/health':
                return self._json(*monitor.readiness(cfg.state))
            if path == '/favicon.ico':
                return self.respond(204, b'', 'image/x-icon')
        body = self.payload() if post else {}
        if post and path == '/api/auth/login':
            token = identity.authenticate(cfg, app.store, body.get('username'), body.get('password'))
            return self._json(200, {'ok':True}, token)
        cookies = SimpleCookie(self.single('Cookie'))
        current = cookies.get(cfg.cookie_name)
        ctx = identity.context(cfg, app.store, current.value if current else '')
        if post and not hmac.compare_digest(ctx['csrf'].encode(),self.single('X-CSRF-Token').encode()):
            raise Denied(403,'csrf','请求校验已过期，请重新载入')
        if post and path == '/api/auth/logout':
            identity.logout(cfg, app.store, ctx)
            return self._json(200, {'ok':True}, '')
        if not post and path in ('/api/session-meta','/api/auth/session'):
            public = {k:ctx[k] for k in ('name','role','csrf','exp','scopes','capabilities','capabilities_version')}
            return self._json(200, {'ok':True, **public})

        def require(*keys):
            if any(k not in ctx['capabilities'] for k in keys):
                raise Denied(403, 'capability_required', '无此操作权限')

        if not post and path == '/api/admin/users':
            require('users.read')
            if ctx['role'] != 'OWNER':
                raise Denied(403, 'owner_required', '仅 OWNER 可读取用户列表')
            return self._json(200, identity.users_overview(cfg, ctx['user_id']))
        if not post and path == '/api/capabilities':
            from vedax_capabilities import user_snapshot, PRESETS
            snap = user_snapshot(cfg.state, ctx['user_id'])
            return self._json(200, {'ok':True, 'role':ctx['role'], 'capabilities':ctx['capabilities'],
                'version':ctx['capabilities_version'], 'fingerprint':ctx['capabilities_fingerprint'],
                'expires_at':ctx['capabilities_expires_at'], 'catalog':snap['catalog'], 'presets':PRESETS})
        if not post and path == '/api/dashboard':
            require('dashboard.read')
            return self._json(200, summary.desk(cfg, app.service, ctx))
        if not post and path in ('/api/ops/desk-summary', '/api/app/desk'):
            require('dashboard.read', 'ops.read', 'alerts.read', 'services.read', 'maintenance.read')
            if ctx['role'] != 'OWNER':
                raise Denied(403,'owner_required','仅 OWNER 可读取工作台摘要')
            return self._json(200, summary.desk(cfg, app.service, ctx))
        if post and path == '/api/ops/decision':
            require('maintenance.diagnose','agent.chat')
            if ctx['role'] != 'OWNER' or body.get('confirm') is not True:
                raise Denied(403,'owner_required','需 OWNER 明确请求')
            with app.decisions:
                if cfg.ai and time.monotonic()-app.last_decision < 30:
                    raise Denied(429,'cooldown','两次判断至少间隔 30 秒')
                app.last_decision = time.monotonic()
                return self._json(200, {'ok':True, 'advisory':monitor.advise(cfg.home)})
        if path.startswith('/api/agent/'):
            if post and path == '/api/agent/chat' and not cfg.ai:
                require('agent.chat')
                raise Denied(503,'provider_disabled','未启用模型，本地诊断仍可用')
            handler = vedax_agent_api.handle_post if post else vedax_agent_api.handle_get
            if handler(self, path, ctx, app.agent):
                return
        if path.startswith('/api/maintenance/'):
            handler = vedax_maintenance.handle_post if post else vedax_maintenance.handle_get
            if handler(self, path, ctx, cfg.state):
                return
        if not post and path.startswith('/api/security/'):
            import vedax_security_api
            if vedax_security_api.handle_get(self, path, ctx):
                return
        if path.startswith('/api/admin/features'):
            handler = vedax_capabilities_api.handle_post if post else vedax_capabilities_api.handle_get
            if handler(self, path, ctx, cfg.state):
                return
        raise Denied(404,'not_found','无此接口')


def serve(cfg, store, service):
    with Server(cfg, store, service) as app:
        worker = threading.Thread(target=run_worker, args=(app,), daemon=True)
        worker.start()
        try:
            if not app.ready.wait(timeout=12):
                raise RuntimeError('采样任务未就绪，检查实例是否已运行')
            print('VedaX Cloud Community RC1 ready', flush=True)
            app.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            app.stop.set()
            worker.join(timeout=12)
            app.agent.close()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='VedaX Cloud Community')
    parser.add_argument('--config', type=Path)
    commands = parser.add_subparsers(dest='command', required=True)
    for cmd in ('init','add-user'):
        sub = commands.add_parser(cmd)
        sub.add_argument('username')
        sub.add_argument('--password-stdin', action='store_true')
        if cmd == 'add-user':
            sub.add_argument('--role', choices=['ADMIN','VIEWER'], default='VIEWER')
    for cmd in ('serve', 'migrate', 'check'):
        commands.add_parser(cmd)
    opt = parser.parse_args()
    cfg = configure(opt.config)
    if opt.command in ('init', 'add-user'):
        password = sys.stdin.readline(1024).rstrip('\r\n') if opt.password_stdin else getpass.getpass('口令 (14–256 位) ')
        if not opt.password_stdin and password != getpass.getpass('重复口令 '):
            raise ValueError('两次口令不一致')
        identity.setup(cfg,create=opt.command=='init')
        identity.add_user(cfg,opt.username,password,getattr(opt,'role','OWNER'))
        print('本机账户已创建')
        return
    store, svc = identity.setup(cfg)
    if opt.command == 'serve':
        serve(cfg,store,svc)
    elif opt.command == 'check':
        with identity.db(cfg.state) as con:
            if con.execute('PRAGMA integrity_check').fetchall()[0][0] != 'ok' or con.execute('PRAGMA foreign_key_check').fetchone():
                raise ValueError('完整性检查失败')
        print('SQLite integrity_check ok')
    else:
        print('Schema',len(identity.SCHEMA))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, OSError, sqlite3.Error) as failure:
        message = str(failure) if type(failure) in (RuntimeError, ValueError) else type(failure).__name__
        sys.exit(message)
