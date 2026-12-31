"""单实例配置。只接受此发行版声明的选项。"""
from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
DEFAULTS = {
    'BIND': '127.0.0.1', 'PORT': '8787', 'ORIGIN': '', 'DATA': '.local',
    'SESSION_MINUTES': '60', 'SAMPLE_SECONDS': '30', 'ALLOW_REPAIR': '0',
    'ENABLE_AI': '0', 'PROVIDERS': '{}', 'AGENT_BUDGET_USD': '1', 'AGENT_TOKENS': '20000',
    'AGENT_HASHES': '{}', 'ENABLE_TELEGRAM': '0', 'TELEGRAM_TOKEN': '', 'TELEGRAM_CHAT': '',
    'TELEGRAM_APPROVER': '', 'TELEGRAM_WEBHOOK_SECRET': '',
}


@dataclass(frozen=True)
class Settings:
    home: Path
    bind: str
    port: int
    origin: str
    lifetime: int
    interval: int
    ai: bool
    telegram: bool

    @property
    def state(self):
        return str(self.home / 'state.sqlite3')

    @property
    def secure(self):
        return self.origin.startswith('https://')

    @property
    def cookie_name(self):
        return '__Host-vc' if self.secure else 'vc_session'


def bounded(value, lower, upper):
    if not value.isdecimal() or not lower <= int(value) <= upper:
        raise ValueError('数值配置超出范围')
    return int(value)


def configure(path: Path | None = None) -> Settings:
    config = (path or ROOT / '.env').absolute()
    opts = {}
    if path or config.exists():
        if config.is_symlink() or not config.is_file():
            raise ValueError('配置须是普通文件')
        if os.name == 'posix' and config.stat().st_mode & 0o077 and config.name != '.env.example':
            raise ValueError('请将配置文件权限设为 600')
        for n, line in enumerate(config.read_text('utf-8-sig').splitlines(), 1):
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            key, sep, value = line.partition('=')
            if not sep or not key.startswith('VC_') or key[3:] not in DEFAULTS or key[3:] in opts:
                raise ValueError(f'配置第 {n} 行异常或重复')
            opts[key[3:]] = value.strip()
    data = {k: os.getenv('VC_' + k, opts.get(k, v)) for k, v in DEFAULTS.items()}
    for name in ('ALLOW_REPAIR', 'ENABLE_AI', 'ENABLE_TELEGRAM'):
        if data[name] not in ('0', '1'):
            raise ValueError('开关仅接受 0 或 1')
    bind = data['BIND']
    if bind not in ('127.0.0.1', '::1'):
        raise ValueError('仅允许回环地址。远程访问请使用本机 HTTPS 反向代理')
    port = bounded(data['PORT'], 1, 65535)
    local = f"http://{'[::1]' if bind == '::1' else bind}:{port}"
    origin = data['ORIGIN'] or local
    if origin != local:
        parts = urlsplit(origin)
        if (not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?', origin)
                or not parts.hostname or not 0 < (parts.port or 443) <= 65535):
            raise ValueError('VC_ORIGIN 需要 HTTPS 源站，例如 https://ops.example.invalid')
    if origin != local:
        origin = origin.lower().removesuffix(':443')
    home = config.parent / data['DATA']
    if not data['DATA'] or home.is_symlink() or home.resolve() in (ROOT, Path(home.resolve().anchor)):
        raise ValueError('请使用独立的数据目录')
    home = home.resolve()
    if home.is_relative_to(ROOT) and home != ROOT / '.local':
        raise ValueError('源码目录内仅允许使用 .local，其他数据请放在仓库外')
    aion = data['ENABLE_AI'] == '1'
    tg = data['ENABLE_TELEGRAM'] == '1'
    if tg:
        if not (re.fullmatch(r'\d+:[\w-]{20,}', data['TELEGRAM_TOKEN'])
                and re.fullmatch(r'[1-9]\d{0,18}', data['TELEGRAM_CHAT'])):
            raise ValueError('仅支持 Telegram 私聊。请检查 Bot 与接收人配置')
        if data['TELEGRAM_APPROVER'] or data['TELEGRAM_WEBHOOK_SECRET']:
            if (not origin.startswith('https://') or data['TELEGRAM_APPROVER'] != data['TELEGRAM_CHAT']
                    or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', data['TELEGRAM_WEBHOOK_SECRET'])):
                raise ValueError('远程审批需 HTTPS、独立 webhook 密钥及与接收人一致的明确审批人')
    try:
        agents = json.loads(data['AGENT_HASHES'])
        if (not isinstance(agents, dict) or len(agents) > 128
                or any(not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}', k)
                       or not isinstance(v, str) or not re.fullmatch('[a-f0-9]{64}', v) for k,v in agents.items())
                or len(set(agents.values())) != len(agents)):
            raise ValueError()
    except ValueError:
        raise ValueError('上报主机及凭据摘要必须一一对应') from None
    raw = data['PROVIDERS'] if aion else '{}'
    try:
        providers = json.loads(raw)
        if not isinstance(providers, dict):
            raise ValueError()
        from community_transport import eligible
        for name, p in providers.items():
            if (not re.fullmatch(r'[\w.-]{1,40}', name) or not isinstance(p, dict)
                    or not eligible(p.get('url', '')) or type(p.get('key')) is not str
                    or not p['key'].strip() or not isinstance(p.get('model'), str) or not p['model'].strip()
                    or set(p) - {'url','key','model','tools','tools_verified','stream','json','priority',
                                'cost_per_1k_in','cost_per_1k_out','max_output','context'}
                    or any(type(p[k]) is not bool for k in ('tools','tools_verified','stream','json') if k in p)
                    or any(type(p[k]) is not int or p[k] < 0 for k in ('max_output','context','priority') if k in p)
                    or any(not math.isfinite(p[k]) or p[k] < 0 for k in ('cost_per_1k_in','cost_per_1k_out') if k in p)):
                raise ValueError()
        budget = float(data['AGENT_BUDGET_USD'])
        if not 0 < budget <= 1000:
            raise ValueError()
    except (TypeError, ArithmeticError, ValueError, AttributeError):
        raise ValueError('模型配置非法，已拒绝启动') from None
    # 防止旧进程环境中的数据库、路由或身份选项影响新实例。
    for key in list(os.environ):
        if key.startswith(('VEDAX_', 'AGNO_')):
            os.environ.pop(key)
    os.environ.update({'VC_' + k: v for k, v in data.items()})
    os.environ.update({
        'VC_DATA': str(home), 'VEDAX_STATE_DB': str(home / 'state.sqlite3'),
        'VEDAX_AGENT_DB': str(home / 'agent.sqlite3'),
        'VEDAX_SECURITY_DB': str(home / 'security.sqlite3'),
        'VEDAX_SECURITY_AGENTS_JSON': json.dumps({'agents': agents}),
        'VEDAX_KNOWLEDGE_DB': str(home / 'knowledge.sqlite3'),
        'VEDAX_LLM_PROVIDERS': raw, 'VEDAX_AGENT_DAILY_BUDGET_USD': str(budget),
        'VEDAX_AGENT_DAILY_TOKEN_BUDGET': str(bounded(data['AGENT_TOKENS'], 1, 1000000)),
        'AGNO_TELEMETRY': 'false', 'AGNO_MONITOR': 'false', 'AGNO_HOME': str(home / 'agent-profile'),
        'DO_NOT_TRACK': '1', 'PYTHON_DOTENV_DISABLED': '1',
    })
    return Settings(home, bind, port, origin, bounded(data['SESSION_MINUTES'], 5, 720)*60,
                    bounded(data['SAMPLE_SECONDS'], 5, 900), aion, tg)
