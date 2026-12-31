"""显式启用的私聊通知。收件、审批和 webhook 认证分别核对。"""
import hashlib
import hmac
import os
import re
import secrets
import time

from community_identity import db, live_context, Denied
import vedax_capabilities as caps
from vedax_alerts import TelegramSender


def _sender():
    return TelegramSender(os.environ['VC_TELEGRAM_TOKEN'], max_attempts=1, timeout=5)


def notify_event(kind, subject, body, host_id=''):
    if os.getenv('VC_ENABLE_TELEGRAM') != '1':
        return False
    # 仅传达类别，不传递运维正文、日志、设备或账户信息。
    label = {'recovery':'事件已恢复', 'task':'任务状态已更新', 'alert':'存在新告警'}.get(kind, '状态已更新')
    return _sender().send_message_once(os.environ['VC_TELEGRAM_CHAT'], 'VedaX Cloud · ' + label,
                                       parse_mode='').ok


def _id(code):
    return hashlib.sha256(code.encode('ascii')).hexdigest()


def announce(cfg, task_id):
    if not cfg.telegram:
        return False
    with db(cfg.state, write=True) as con:
        task = con.execute("""SELECT * FROM maint_tasks WHERE task_id=? AND status='AWAITING_APPROVAL'
                           AND approval_expires_at>?""", (task_id, time.time())).fetchone()
        if not task or task['runbook_id'] not in ('secure_backup','policy_recovery'):
            return False
        code = secrets.token_urlsafe(18)
        if not con.execute('INSERT OR IGNORE INTO vc_approvals VALUES(?,?,?,NULL)',
                           (_id(code), task_id, time.time())).rowcount:
            return False
    can_approve = os.getenv('VC_TELEGRAM_APPROVER') and os.getenv('VC_TELEGRAM_WEBHOOK_SECRET')
    buttons = {'inline_keyboard': [[{'text':'同意','callback_data':'allow.'+code},
                                    {'text':'拒绝','callback_data':'deny.'+code}]]}
    action = '恢复监控阈值，失败自动还原' if task['runbook_id'] == 'policy_recovery' else '创建本机状态备份'
    text = 'VedaX Cloud · OWNER 审批\n本实例 · ' + action + '\n任务尾号 ' + task_id[-8:]
    return _sender().send_message_once(os.environ['VC_TELEGRAM_CHAT'], text,
                                       reply_markup=buttons if can_approve else None, parse_mode='').ok


def consume(cfg, service, secret, update):
    reject = Denied(403, 'bad_callback', '无效审批')
    expected = os.getenv('VC_TELEGRAM_WEBHOOK_SECRET', '')
    if not cfg.telegram or not expected or not hmac.compare_digest(expected.encode(), secret.encode()):
        raise reject
    try:
        q = update['callback_query']
        msg = q['message']
        chat = msg['chat']
        actor = q['from']
        value = q['data']
        if (not isinstance(value, str) or chat['type'] != 'private' or actor['is_bot'] is not False
                or msg.get('forward_origin') or msg.get('forward_date')
                or str(chat['id']) != os.environ['VC_TELEGRAM_CHAT']
                or str(actor['id']) != os.environ['VC_TELEGRAM_APPROVER']
                or actor['id'] != chat['id']):
            raise reject
        match = re.fullmatch(r'(allow|deny)\.([a-zA-Z0-9_-]{24})', value)
    except (AttributeError, TypeError, KeyError):
        raise reject from None
    who = caps.resolve_owner_id()
    if not match or not who:
        raise reject
    ctx = live_context(cfg, who)
    if 'maintenance.approve' not in ctx['capabilities'] or ctx['role'] != 'OWNER':
        raise reject
    with db(cfg.state, write=True) as con:
        issued = con.execute("""UPDATE vc_approvals SET used=?
             WHERE code=? AND used IS NULL AND issued>? RETURNING task""",
                             (time.time(), _id(match[2]), time.time()-1800)).fetchone()
        if not issued:
            raise Denied(409, 'expired_callback', '审批已处理或过期')
    # 原队列仍校验状态、审批时限与执行时的实时授权。
    service.approve_task(ctx, issued['task'], approve=match[1]=='allow')
    return {'ok': True}
