"""Synthetic instances only. No instance data, identity or external account prerequisites."""
from contextlib import closing
from dataclasses import replace
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import app
import community_identity as ident
import community_monitor as mon
from community_config import configure
import vedax_agent_tools as tools
import vedax_maintenance as maint
import vedax_mcp_auth as devices
import vedax_notify as notify

SAMPLE = Path(__file__).resolve().parents[1] / '.env.example'


def free_port():
    with closing(socket.socket()) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.key = secrets.token_urlsafe(36)
        env = patch.dict(os.environ, VC_DATA=tmp.name, VC_PORT=str(free_port()),
                         VC_AGENT_HASHES=json.dumps({'test-host':ident.digest(self.key)}))
        env.start()
        self.addCleanup(env.stop)
        self.cfg = configure(SAMPLE)
        self.store, self.svc = ident.setup(self.cfg, create=True)
        self.password = secrets.token_urlsafe(28)
        ident.add_user(self.cfg, 'maintainer', self.password, 'OWNER')
        self.owner = self.sign_in('maintainer')

    def sign_in(self, name):
        token = ident.authenticate(self.cfg, self.store, name, self.password)
        return ident.context(self.cfg, self.store, token)

    def row(self, sql, *args):
        with ident.db(self.cfg.state) as con:
            return con.execute(sql, args).fetchone()


class Storage(unittest.TestCase):
    def test_migration_and_refuse_downgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'v1.sqlite3'
            import vedax_state
            vedax_state.StateStore(str(path)).ensure_initialized()
            with ident.db(path, write=True) as con:
                con.execute('CREATE TABLE vc_migrations(version INTEGER PRIMARY KEY, applied REAL NOT NULL)')
                con.execute('INSERT INTO vc_migrations VALUES(1, 1)')
                for sql in ident.SCHEMA[0]:
                    con.execute(sql)
                con.execute("INSERT INTO user_roles(user_id,role,username,updated_at,updated_by) VALUES(1,'VIEWER','reader',1,1)")
            ident.migrate(path)
            ident.migrate(path)
            with ident.db(path, write=True) as con:
                self.assertEqual(con.execute('SELECT count(*) FROM vc_samples').fetchone()[0], 0)
                self.assertEqual(con.execute('SELECT max(version) FROM vc_migrations').fetchone()[0], 2)
                self.assertEqual(con.execute('SELECT username FROM user_roles WHERE user_id=1').fetchone()[0], 'reader')
                self.assertEqual(con.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
                self.assertIsNone(con.execute('PRAGMA foreign_key_check').fetchone())
                con.execute('INSERT INTO vc_migrations VALUES(3, 2)')
            with self.assertRaises(ValueError):
                ident.migrate(path)

    def test_config_rejects_ambiguous_or_unsafe_settings(self):
        for data in (dict(VC_BIND='0.0.0.0'), dict(VC_ORIGIN='http://ops.example.invalid'),
                     dict(VC_ENABLE_TELEGRAM='1'), dict(VC_DATA='.'), dict(VC_SESSION_MINUTES='0'),
                     dict(VC_ENABLE_AI='1', VC_PROVIDERS=json.dumps({'example':{'url':'http://example.invalid'}}))):
            with self.subTest(names=list(data)), patch.dict(os.environ, data), self.assertRaises(ValueError):
                configure(SAMPLE)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, VC_DATA=tmp, VC_ORIGIN='https://ops.example.invalid:443'):
            cfg = configure(SAMPLE)
            self.assertEqual(cfg.origin, 'https://ops.example.invalid')
            self.assertTrue(cfg.secure)
            (cfg.home/'other').write_text('occupied')
            with self.assertRaises(ValueError):
                ident.setup(cfg, create=True)


class Recovery(Fixture):
    def setUp(self):
        super().setUp()
        self.path = self.cfg.home / 'monitor.json'
        self.before = b'{"cpu":200}' + b'\n'
        self.path.write_bytes(self.before)
        self.params = {'digest':mon.sha(self.before)}
        self.worker = maint.MaintenanceWorker(self.svc)
        self.assertFalse(mon.policy_status(self.cfg.home)['repairable'])
        os.environ['VC_ALLOW_REPAIR'] = '1'

    def queue(self, approve=True):
        task = self.svc.create_task(self.owner, 'policy_recovery', self.params, 'example-task')
        self.assertEqual(task['status'], 'AWAITING_APPROVAL')
        if approve:
            self.svc.approve_task(self.owner, task['task_id'], True)
        return task['task_id']

    def test_decision_gate_and_idempotency(self):
        self.assertEqual(mon.inspect_policy(self.cfg.home)['status'], 'VULNERABLE')
        self.assertEqual(mon.advise(self.cfg.home)['decision_status'], 'UNAVAILABLE')
        uid = self.queue(False)
        self.assertIsNone(self.worker.run_once())
        self.assertEqual(self.path.read_bytes(), self.before)
        again = self.svc.create_task(self.owner, 'policy_recovery', self.params, 'example-task')
        self.assertTrue(again['duplicate'])
        self.assertEqual(uid, again['task_id'])
        with self.assertRaises(maint.MaintenanceError) as error:
            self.svc.create_task(self.owner, 'policy_recovery', {'digest':mon.sha(b'changed')}, 'example-task')
        self.assertEqual(error.exception.code, 'idempotency_conflict')
        self.svc.approve_task(self.owner, uid)
        self.assertEqual(self.worker.run_once(), 'SUCCEEDED')
        mon.settle(self.cfg.home)
        self.assertEqual(self.path.read_bytes(), mon.REFERENCE)
        self.assertEqual((self.cfg.home/'recovery'/(uid+'.before')).read_bytes(), self.before)
        self.assertIsNone(mon.inspect_policy(self.cfg.home))

    def test_stale_approval_and_stale_claim(self):
        uid = self.queue()
        new = b'{"cpu":-1}'
        self.path.write_bytes(new)
        self.assertTrue(self.svc.acquire_worker_lease(self.worker.owner))
        self.assertFalse(self.svc.acquire_worker_lease('other-worker'))
        task = self.svc.claim_task(self.worker.owner)
        self.assertEqual(uid, task['task_id'])
        with self.assertRaises(maint.MaintenanceError):
            self.svc.execute_claimed(task, 'other-worker')
        self.assertEqual(self.svc.execute_claimed(task, self.worker.owner), 'BLOCKED')
        self.assertEqual(self.path.read_bytes(), new)

    def test_expired_approval(self):
        uid = self.queue(False)
        with self.assertRaises(maint.MaintenanceError) as error:
            self.svc.approve_task(self.owner, uid, now=time.time()+86400)
        self.assertEqual(error.exception.code, 'approval_expired')
        self.assertIsNone(self.worker.run_once())
        self.assertEqual(self.path.read_bytes(), self.before)

    def test_bad_postcondition_restores_exact_bytes(self):
        uid = self.queue()
        with patch.object(mon, 'verify_policy', return_value=False):
            self.assertEqual(self.worker.run_once(), 'ROLLED_BACK')
        mon.settle(self.cfg.home)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.svc.get_task(self.owner, uid)['rollback_status'], 'ROLLED_BACK')
        self.assertFalse((self.cfg.home/'repair.pending').exists())

    def test_failed_rollback_preserves_evidence(self):
        uid = self.queue()
        with patch.object(mon, 'verify_policy', return_value=False), patch.object(mon, 'restore_policy', side_effect=OSError()):
            self.assertEqual(self.worker.run_once(), 'BLOCKED')
        mon.settle(self.cfg.home)
        self.assertTrue((self.cfg.home/'repair.pending').exists())
        self.assertEqual(self.svc.get_task(self.owner, uid)['error_code'], 'rollback_failed')
        self.assertEqual((self.cfg.home/'recovery'/(uid+'.before')).read_bytes(), self.before)

    def test_interrupted_write_is_recovered_after_lease_expiry(self):
        uid = self.queue()
        with patch.object(mon, 'verify_policy', side_effect=KeyboardInterrupt()), self.assertRaises(KeyboardInterrupt):
            self.worker.run_once()
        mon.settle(self.cfg.home)
        self.assertEqual(self.path.read_bytes(), mon.REFERENCE)
        with ident.db(self.cfg.state, write=True) as con:
            con.execute('UPDATE maint_tasks SET lease_expires_at=0 WHERE task_id=?', (uid,))
        mon.settle(self.cfg.home)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.svc.get_task(self.owner, uid)['status'], 'ROLLED_BACK')


class Controls(Fixture):
    def test_device_enrollment_revocation(self):
        store = devices.DeviceStore(str(self.cfg.home/'mcp-devices.sqlite3'), state_db_path=self.cfg.state)
        code = store.create_pairing_code(self.owner['user_id'])['pairing_code']
        paired = store.pair_device(code)
        with self.assertRaises(devices.McpAuthError):
            store.pair_device(code)
        self.assertEqual(store.authenticate(paired['token'])['scopes'], ['mcp.read'])
        self.assertTrue(store.revoke(paired['device_id']))
        with self.assertRaises(devices.McpAuthError):
            store.authenticate(paired['token'])

    def test_owner_unique_and_sessions_revocable(self):
        with self.assertRaises(ValueError):
            ident.add_user(self.cfg, 'another', self.password, 'OWNER')
        with ident.db(self.cfg.state) as con:
            self.assertEqual(con.execute("SELECT count(*) FROM user_roles WHERE role='OWNER'").fetchone()[0], 1)
        token = ident.authenticate(self.cfg, self.store, 'maintainer', self.password)
        ctx = ident.context(self.cfg, self.store, token)
        self.assertNotEqual(ctx['jti'], token)
        ident.logout(self.cfg, self.store, ctx)
        with self.assertRaises(ident.Denied):
            ident.context(self.cfg, self.store, token)

    def test_readonly_context_does_not_acquire_live_write_grant(self):
        readonly = dict(self.owner, capabilities=['maintenance.backup'])
        tc = tools.ToolContext(readonly, self.svc, None, 'example', time.time()+10, cap_resolver=lambda:self.owner)
        with tools.bind(tc):
            self.assertEqual(tools.create_backup()['error'], 'permission_denied')
            tc.ctx = dict(self.owner, capabilities=['agent.tools.read'])
            self.assertEqual(tools.get_metrics()['error'], 'permission_denied')
            tc.cap_resolver = lambda: {'blocked':True}
            self.assertEqual(tools.create_backup()['error'], 'revoked_session')
        self.assertFalse(self.svc.list_tasks(self.owner))

    def test_bot_approval_binds_sender_chat_secret_and_single_use(self):
        cfg = replace(self.cfg, telegram=True)
        uid = self.svc.create_task(self.owner, 'secure_backup', {})['task_id']
        who = secrets.randbelow(50000)+1
        secret = secrets.token_urlsafe(40)
        with patch.dict(os.environ, VC_TELEGRAM_CHAT=str(who), VC_TELEGRAM_APPROVER=str(who),
                        VC_TELEGRAM_WEBHOOK_SECRET=secret), patch.object(notify, '_sender') as sender:
            send = sender.return_value.send_message_once
            send.return_value.ok = True
            self.assertTrue(notify.announce(cfg, uid))
            button = send.call_args.kwargs['reply_markup']['inline_keyboard'][0][0]
            q = {'from':{'id':who,'is_bot':False}, 'message':{'chat':{'id':who, 'type':'private'}},
                 'data':button['callback_data']}
            def call(query, key=secret):
                return notify.consume(cfg, self.svc, key, {'callback_query':query})
            for bad in (dict(q, **{'from':{'id':who+1,'is_bot':False}}),
                        dict(q, message={'chat':{'id':who+1,'type':'private'}}),
                        dict(q, message={'chat':{'id':who,'type':'group'}})):
                with self.assertRaises(ident.Denied):
                    call(bad)
            with self.assertRaises(ident.Denied):
                call(q, '')
            self.assertTrue(call(q)['ok'])
            with self.assertRaises(ident.Denied) as duplicate:
                call(q)
            self.assertEqual(duplicate.exception.status, 409)
            self.assertEqual(self.svc.get_task(self.owner, uid)['status'], 'QUEUED')
            send.assert_called_once()


class HTTP(Fixture):
    def setUp(self):
        super().setUp()
        self.http = app.Server(self.cfg, self.store, self.svc)
        self.thread = threading.Thread(target=self.http.serve_forever, args=(0.05,), daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.headers = {'Origin':self.cfg.origin, 'Content-Type':'application/json'}

    def stop_server(self):
        self.http.shutdown()
        self.thread.join(4)
        self.http.server_close()
        self.http.agent.close()

    def api(self, path, data=None, status=200, headers=None):
        body = json.dumps(data).encode() if data is not None and not isinstance(data, bytes) else data
        with closing(http.client.HTTPConnection(self.cfg.bind, self.cfg.port, timeout=10)) as c:
            c.request('POST' if body is not None else 'GET', path, body,
                      self.headers if headers is None else headers)
            response = c.getresponse()
            raw = response.read()
            self.assertEqual(response.status, status, path)
            self.assertEqual(response.getheader('Cache-Control'), 'no-store')
            self.assertEqual(response.getheader('X-Content-Type-Options'), 'nosniff')
            self.cookie = response.getheader('Set-Cookie')
            return json.loads(raw)

    def login(self, name):
        self.api('/api/auth/login', dict(username=name, password=self.password))
        self.assertIn('HttpOnly', self.cookie)
        self.assertIn('SameSite=Strict', self.cookie)
        self.headers['Cookie'] = self.cookie.split(';')[0]
        info = self.api('/api/session-meta')
        self.headers['X-CSRF-Token'] = info['csrf']
        return info

    def test_session_origin_csrf_and_default_integrations(self):
        self.api('/api/dashboard', status=401)
        self.api('/api/auth/login', {}, 403, {})
        self.api('/api/auth/login', {}, 403, dict(self.headers, Origin='https://ops.example.invalid'))
        self.api('/api/health', status=403, headers={'Host':'ops.example.invalid'})
        self.api('/api/auth/login', b'{"username":"example","username":"example"}', 400)
        self.api('/api/auth/login', dict(username='maintainer', password=''), 401)
        self.assertEqual(self.login('maintainer')['role'], 'OWNER')
        self.api('/api/auth/logout', {}, 403, {k:v for k,v in self.headers.items() if k != 'X-CSRF-Token'})
        self.api('/.env', status=404)
        self.api('/.local/state.sqlite3', status=404)
        self.api('/api/ops/decision', {}, 403)
        self.assertEqual(self.api('/api/agent/chat', {'message':'hello'}, 503)['code'], 'provider_disabled')
        self.api('/api/telegram/webhook', {}, 403)
        self.api('/api/auth/logout', {})
        self.api('/api/dashboard', status=401)

    def test_viewer_and_live_capability_change(self):
        ident.add_user(self.cfg, 'reader', self.password, 'VIEWER')
        reader = self.row("SELECT uid FROM vc_users WHERE login='reader'")[0]
        self.assertEqual(self.login('reader')['capabilities'], ['dashboard.read'])
        self.api('/api/dashboard')
        self.api('/api/admin/features', {}, 403)
        self.api('/api/admin/users', status=403)
        self.assertEqual(self.api('/api/capabilities')['capabilities'], ['dashboard.read'])
        self.api('/api/ops/desk-summary', status=403)
        self.api('/api/maintenance/tasks', {'runbook_id':'secure_backup'}, 403)
        self.api('/api/security/overview', status=403)
        viewer = self.headers.copy()
        self.login('maintainer')
        ident.add_user(self.cfg, 'operator', self.password, 'ADMIN')
        directory = self.api('/api/admin/users')
        self.assertEqual([u['user_id'] for u in directory['viewers']], [reader])
        self.assertEqual([u['username'] for u in directory['admins_permanent']], ['operator'])
        self.assertNotIn('verifier', json.dumps(directory))
        self.assertNotIn('db.restore', self.api('/api/capabilities')['capabilities'])
        for action, status in (('grant',200),('revoke',403)):
            self.api('/api/admin/features', {'target_user_id':reader, action:['security.read']})
            self.api('/api/security/overview', headers=viewer, status=status)

    def test_host_upload_is_scoped_and_fresh(self):
        path = '/api/security/agent/report'
        info = {'schema':1,'host_id':'test-host','scanned_at_ts':time.time(),'scan_ok':True,'findings':[]}
        auth = {'Content-Type':'application/json', 'X-Vedax-Host':info['host_id'], 'Authorization':'Bearer '+self.key}
        self.api(path, info, 401, {})
        self.api(path, info, 403, dict(auth, Origin=self.cfg.origin))
        self.api(path, info, 401, {**auth,'X-Vedax-Host':'unknown'})
        self.api(path, dict(info, host_id='different'), 400, auth)
        self.api(path, dict(info, scanned_at_ts=time.time()-600), 400, auth)
        self.assertTrue(self.api(path, info, headers=auth)['ok'])
        self.api(path, dict(info, scanned_at_ts=time.time()-60), 409, auth)
        self.login('maintainer')
        self.assertTrue(self.api('/api/security/host?host=test-host')['ok'])

    def test_missing_source_does_not_clear_history_or_retain_private_fields(self):
        path = '/api/security/agent/report'
        payload = json.loads((SAMPLE.parent/'examples/report.json').read_text('utf8'))
        payload['scanned_at_ts'] = time.time()-4
        marker = secrets.token_urlsafe(24)
        payload['system']['hostname'] = marker
        payload['private_field'] = marker
        payload['findings'][0]['summary'] = 'token=' + marker
        auth = {'Content-Type':'application/json', 'X-Vedax-Host':payload['host_id'], 'Authorization':'Bearer '+self.key}
        self.login('maintainer')
        self.api(path, payload, headers=auth)
        query = '/api/security/host?host=test-host'
        report = self.api(query)
        self.assertEqual(len(report['findings']), 1)
        self.assertNotIn(marker, json.dumps(report))
        with ident.db(self.cfg.home/'security.sqlite3') as con:
            self.assertNotIn(marker, con.execute('SELECT report_json FROM hosts').fetchone()[0])
        incomplete = dict(payload, scanned_at_ts=time.time()-2, findings=[])
        del incomplete['tracker']
        reply = self.api(path, incomplete, headers=auth)
        self.assertEqual(reply['score']['grade'], 'UNKNOWN')
        self.assertEqual([f['status'] for f in self.api(query)['findings']], ['open'])
        self.api(path, dict(payload, scanned_at_ts=time.time(), findings=[]), headers=auth)
        closed = self.api(query)['findings']
        self.assertEqual([f['status'] for f in closed], ['resolved'])
        self.assertEqual(closed[0]['finding_key'], report['findings'][0]['finding_key'])
        self.assertIsNotNone(closed[0]['resolved_at'])
