"""Các lớp bảo vệ bắt buộc của collector (đọc-chỉ, không làm phiền hệ thống nguồn).

- ReadOnlySession: chỉ cho GET/HEAD. Ngoại lệ DUY NHẤT là đăng nhập / đăng xuất phiên do driver khai báo
  (vd. POST /redfish/v1/SessionService/Sessions, DELETE đúng URI phiên của mình). Mọi URL chứa Actions,
  LogServices, xuất TSR/AHS... bị chặn kể cả với GET.
- AuthError: lỗi xác thực / quyền ở BẤT KỲ nguồn nào -> dừng toàn bộ job, không thử lại (tránh khoá tài khoản AD).
- Giãn cách giữa các request tới cùng một máy (BMC yếu), timeout ngắn, không retry tự động.
"""
import logging
import re
import threading
import time
from urllib.parse import urlsplit

import requests
import urllib3

log = logging.getLogger('collector')

# Cấm tuyệt đối (mọi method): hành động (power, reset, snapshot...), log lớn, xuất TSR / AHS / SupportAssist
DENY_URL = re.compile(
    r'/Actions/|LogServices|ActiveHealthSystem|SupportAssist|TechSupport|DellLCService|DellJobService|'
    r'/UpdateService|/TaskService|/EventService|/JobService|/VirtualMedia|/status/(start|stop|reboot|shutdown|reset|suspend|resume)|'
    r'/snapshot|/migrate|/vncproxy|/termproxy|/spiceproxy|/agent/(exec|file-)',
    re.I)


class AuthError(Exception):
    """Lỗi xác thực / phân quyền: dừng toàn bộ job (circuit breaker), không retry."""


class SafetyError(Exception):
    """Collector định gọi một request bị cấm (lỗi lập trình hoặc cấu hình) -> dừng."""


class SourceError(Exception):
    """Lỗi tạm thời của một nguồn (timeout, 5xx...): bỏ qua nguồn đó, các nguồn khác vẫn chạy."""


class CircuitBreaker:
    """Một cầu dao cho cả lần chạy: mở là mọi nguồn dừng ngay."""

    def __init__(self):
        self._open = threading.Event()
        self.reason = ''

    def trip(self, reason):
        if not self._open.is_set():
            self.reason = reason
            self._open.set()
            log.error('[CIRCUIT BREAKER] %s -> dừng toàn bộ job, không thử lại', reason)

    @property
    def tripped(self):
        return self._open.is_set()

    def check(self):
        if self._open.is_set():
            raise AuthError(f'job đã dừng: {self.reason}')


class ReadOnlySession:
    """requests.Session bọc lại: chỉ GET/HEAD (+ đúng các request đăng nhập/đăng xuất được khai báo)."""

    def __init__(self, base_url, breaker, *, verify=True, timeout=20, delay=0.0, name=''):
        self.base = base_url.rstrip('/')
        self.host = urlsplit(self.base).netloc
        self.name = name or self.host
        self.breaker = breaker
        self.timeout = timeout
        self.delay = float(delay or 0)
        self._last = 0.0
        self._allowed = set()          # (METHOD, path) được phép ngoài GET
        self.s = requests.Session()
        self.s.verify = verify
        self.s.headers.update({'Accept': 'application/json', 'User-Agent': 'netbox-inventory-collector/1.0 (read-only)'})
        if verify is False:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.calls = 0

    def allow(self, method, path):
        self._allowed.add((method.upper(), self._path(path)))

    def _path(self, url):
        return urlsplit(url).path if url.startswith('http') else url

    def _url(self, path):
        return path if path.startswith('http') else self.base + path

    def request(self, method, path, **kw):
        method = method.upper()
        url = self._url(path)
        if urlsplit(url).netloc != self.host:
            raise SafetyError(f'{self.name}: chặn request tới máy khác {url}')
        p = self._path(url)
        if DENY_URL.search(p):
            raise SafetyError(f'{self.name}: chặn URL bị cấm {method} {p}')
        if method not in ('GET', 'HEAD') and (method, p) not in self._allowed:
            raise SafetyError(f'{self.name}: chặn {method} {p} (collector chỉ đọc)')
        self.breaker.check()
        wait = self._last + self.delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            r = self.s.request(method, url, timeout=self.timeout, allow_redirects=False, **kw)
        except requests.RequestException as exc:
            raise SourceError(f'{self.name}: {type(exc).__name__}: {exc}') from None
        finally:
            self._last = time.monotonic()
            self.calls += 1
        if r.status_code in (401, 403):
            self.breaker.trip(f'{self.name}: HTTP {r.status_code} tại {method} {p}')
            raise AuthError(f'{self.name}: HTTP {r.status_code}')
        return r

    def get_json(self, path, ok404=False, **kw):
        r = self.request('GET', path, **kw)
        if r.status_code == 404 and ok404:
            return None
        if r.status_code >= 400:
            raise SourceError(f'{self.name}: HTTP {r.status_code} tại GET {self._path(self._url(path))}')
        try:
            return r.json()
        except ValueError:
            raise SourceError(f'{self.name}: phản hồi không phải JSON tại {path}') from None

    def close(self):
        self.s.close()
