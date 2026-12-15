"""Client NetBox REST API tối giản (requests). KHÔNG có hàm xoá: collector không bao giờ xoá dữ liệu NetBox.

Token v2 (nbt_...) -> 'Authorization: Bearer', token cũ -> 'Token'. 401/403 -> cầu dao mở, dừng job.
"""
import logging

import requests

from .safety import AuthError

log = logging.getLogger('collector.netbox')


class NetBoxError(Exception):
    pass


class NetBox:
    def __init__(self, url, token, breaker, verify=True, timeout=30):
        self.url = url.rstrip('/')
        self.breaker = breaker
        self.timeout = timeout
        self.s = requests.Session()
        self.s.verify = verify
        scheme = 'Bearer' if token.startswith('nbt_') else 'Token'
        self.s.headers.update({'Authorization': f'{scheme} {token}', 'Accept': 'application/json',
                               'Content-Type': 'application/json',
                               'User-Agent': 'netbox-inventory-collector/1.0'})
        self.writes = 0

    def _req(self, method, path, **kw):
        self.breaker.check()
        url = path if path.startswith('http') else f'{self.url}/api/{path.lstrip("/")}'
        try:
            r = self.s.request(method, url, timeout=self.timeout, **kw)
        except requests.RequestException as exc:
            raise NetBoxError(f'NetBox: {type(exc).__name__}: {exc}') from None
        if r.status_code in (401, 403):
            self.breaker.trip(f'NetBox: HTTP {r.status_code} tại {method} {path} ({r.text[:200]})')
            raise AuthError(f'NetBox HTTP {r.status_code}')
        if r.status_code >= 400:
            raise NetBoxError(f'NetBox {method} {path}: HTTP {r.status_code}: {r.text[:500]}')
        return r.json() if r.content else None

    # ---------------------------------------------------------------- đọc
    def list(self, endpoint, **params):
        params = {k: v for k, v in params.items() if v is not None}
        params.setdefault('limit', 500)
        out, page = [], self._req('GET', endpoint, params=params)
        while True:
            out += page.get('results') or []
            if not page.get('next'):
                return out
            page = self._req('GET', page['next'])

    def first(self, endpoint, **params):
        params['limit'] = 1
        res = self._req('GET', endpoint, params={k: v for k, v in params.items() if v is not None})
        return (res.get('results') or [None])[0]

    def get(self, endpoint, pk):
        return self._req('GET', f'{endpoint.rstrip("/")}/{pk}/')

    # ---------------------------------------------------------------- ghi (không có xoá)
    def create(self, endpoint, data):
        self.writes += 1
        return self._req('POST', endpoint, json=data)

    def update(self, endpoint, pk, data):
        self.writes += 1
        return self._req('PATCH', f'{endpoint.rstrip("/")}/{pk}/', json=data)

    def status(self):
        return self._req('GET', 'status/')

    def call(self, method, path, data=None):
        """API điều khiển của plugin (claim / result). Chỉ GET / POST — không có xoá."""
        if method not in ('GET', 'POST'):
            raise NetBoxError(f'method {method} không được phép')
        return self._req(method, path, json=data) if method == 'POST' else self._req('GET', path)
