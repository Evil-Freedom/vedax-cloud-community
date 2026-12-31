"""可选外呼。只接受管理员预先配置的完整目标，禁止跟随跳转。"""
import json
import os
from urllib import request, parse


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def eligible(url):
    if not isinstance(url, str) or any(ch.isspace() or ch in '\\#' for ch in url):
        return False
    try:
        p = parse.urlsplit(url)
        return bool(p.hostname and p.username is None and p.password is None and not p.query
                    and (p.port is None or 0 < p.port < 65536)
                    and (p.scheme == 'https' or (p.scheme == 'http' and p.hostname in ('127.0.0.1', '::1'))))
    except ValueError:
        return False


def open_request(req, *, timeout):
    targets = json.loads(os.environ.get('VEDAX_LLM_PROVIDERS') or '{}')
    if (os.getenv('VC_ENABLE_AI') != '1' or not eligible(req.full_url)
            or req.full_url not in {p.get('url') for p in targets.values()} or req.get_method() != 'POST'):
        raise PermissionError('provider disabled or destination mismatch')
    return request.build_opener(request.ProxyHandler({}), NoRedirect()).open(req, timeout=min(timeout, 90))


def telegram_request(req, *, timeout):
    p = parse.urlsplit(req.full_url)
    prefix = '/bot' + os.environ.get('VC_TELEGRAM_TOKEN', '') + '/'
    if (os.getenv('VC_ENABLE_TELEGRAM') != '1' or not eligible(req.full_url)
            or p.scheme != 'https' or p.netloc != 'api.telegram.org' or req.get_method() != 'POST'
            or p.path not in {prefix+s for s in ('sendMessage', 'editMessageText', 'answerCallbackQuery')}):
        raise PermissionError('telegram disabled or destination mismatch')
    return request.build_opener(request.ProxyHandler({}), NoRedirect()).open(req, timeout=min(timeout, 10))
