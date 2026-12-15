"""Chạy Web check (giống Web scenario của Zabbix). Gọi từ script HealthCheck mỗi phút.

Item sinh ra trên đối tượng WebCheck:
  web.up (1/0), web.code (mã HTTP), web.time (ms), web.match (1/0, khi có match_text), web.cert_days (ngày còn lại)
"""
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone as dt_tz
from urllib.parse import urlparse

from .models import WebCheck

USER_AGENT = 'NetBox-Monitor/2 (+netbox_monitor)'


def code_ok(code, spec):
    for part in str(spec or '200-399').replace(' ', '').split(','):
        if '-' in part:
            lo, hi = part.split('-', 1)
            if lo.isdigit() and hi.isdigit() and int(lo) <= code <= int(hi):
                return True
        elif part.isdigit() and int(part) == code:
            return True
    return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def cert_expiry(host, port, timeout):
    """Ngày hết hạn chứng chỉ (đọc cả chứng chỉ tự ký / sai tên, chỉ để biết hạn)."""
    try:
        from cryptography import x509
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        exp = getattr(cert, 'not_valid_after_utc', None) or cert.not_valid_after.replace(tzinfo=dt_tz.utc)
        return exp
    except Exception:
        return None


def run_one(check):
    """Trả về (values, opdata, kết quả để cập nhật model)."""
    res = {'code': None, 'time': None, 'error': '', 'up': 0, 'match': None, 'cert': None}
    url = check.url if '://' in check.url else f'http://{check.url}'
    parsed = urlparse(url)
    handlers = [] if check.follow_redirects else [_NoRedirect()]
    if not check.verify_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method=check.method, headers={'User-Agent': USER_AGENT})
    t0 = time.monotonic()
    body = b''
    try:
        with opener.open(req, timeout=check.timeout) as r:
            res['code'] = r.status
            if check.method == 'GET' and check.match_text:
                body = r.read(2_000_000)
    except urllib.error.HTTPError as e:
        res['code'] = e.code
        if check.match_text:
            try:
                body = e.read(2_000_000)
            except Exception:
                pass
    except Exception as e:
        reason = getattr(e, 'reason', e)
        res['error'] = str(reason)[:300]
    res['time'] = (time.monotonic() - t0) * 1000
    if res['code'] is not None:
        res['up'] = 1 if code_ok(res['code'], check.expected_codes) else 0
        if not res['up']:
            res['error'] = f'HTTP {res["code"]} (expected {check.expected_codes})'
    if check.match_text and res['code'] is not None:
        res['match'] = 1 if check.match_text.encode() in body or check.match_text in body.decode('utf-8', 'ignore') else 0
    if parsed.scheme == 'https':
        res['cert'] = cert_expiry(parsed.hostname, parsed.port or 443, check.timeout)

    values = {
        'web.up': {'value': res['up'], 'name': 'Web availability', 'units': 'state'},
        'web.code': {'value': res['code'], 'name': 'HTTP status code', 'units': ''},
        'web.time': {'value': res['time'] if res['code'] is not None else None, 'name': 'Response time',
                     'units': 'ms'},
    }
    if res['match'] is not None:
        values['web.match'] = {'value': res['match'], 'name': f'Content match "{check.match_text}"', 'units': 'state'}
    if res['cert']:
        days = (res['cert'] - datetime.now(dt_tz.utc)).total_seconds() / 86400
        values['web.cert_days'] = {'value': round(days, 1), 'name': 'SSL certificate expires in', 'units': 'days'}
    opdata = (f'HTTP {res["code"]} · {res["time"]:.0f} ms' if res['code'] is not None
              else f'Error: {res["error"]}')
    return values, opdata, res


def run_all():
    checks = list(WebCheck.objects.filter(enabled=True).select_related('device', 'virtual_machine')
                  .prefetch_related('tags'))
    if not checks:
        return []
    with ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(run_one, checks))
    return [(c, *r) for c, r in zip(checks, results)]
