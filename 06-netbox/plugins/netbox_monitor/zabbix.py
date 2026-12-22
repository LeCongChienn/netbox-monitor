"""Tích hợp với Zabbix CÓ SẴN của công ty qua JSON-RPC API (tuỳ chọn: không có Zabbix thì để tắt).

  Cấu hình : Monitor → Settings → Zabbix (model ZabbixSettings: URL, token mã hoá, TLS, bật / tắt từng phần).
             Chưa lưu cấu hình trên giao diện thì dùng biến cũ trong 06-netbox/.env: ZABBIX_URL, ZABBIX_API_TOKEN,
             ZABBIX_WEB_URL.
  Zabbix -> NetBox : - script "Zabbix: import hosts" (zabbiximport.py): host, IP, interface, phần cứng, OS, CPU/RAM/
                       disk, hàng xóm LLDP -> Device / VM / Interface / IP / Cable; dựng Network map theo site.
                     - mỗi phút HealthCheck gọi pull_problems(): problem đang mở trên Zabbix hiện thành Problem trong
                       NetBox (item_key "zabbix:<eventid>"), đóng khi Zabbix hồi phục, acknowledge đồng bộ hai chiều.
  NetBox -> Zabbix : script "Zabbix: đồng bộ host" (scripts/zabbix_sync.py) tạo / cập nhật host cho Device/VM gắn tag
                     "zabbix" (cần token có quyền ghi; import chỉ cần quyền đọc).
Host Zabbix được nối với NetBox bằng custom field zabbix_hostid (import ghi), tag Zabbix netbox =
"dcim.device:<id>" (zabbix_sync ghi), hoặc trùng tên.
Không đăng nhập bằng user / mật khẩu: chỉ dùng API token (Zabbix ≥ 5.4).
"""
import json
import os
import re
import ssl
import urllib.request
from datetime import datetime, timezone as dt_tz

from django.contrib.contenttypes.models import ContentType

from dcim.models import Device
from virtualization.models import VirtualMachine

from .choices import SeverityChoices
from .models import Problem

PREFIX = 'zabbix:'
SEVERITY = {'0': SeverityChoices.INFO, '1': SeverityChoices.INFO, '2': SeverityChoices.WARNING,
            '3': SeverityChoices.AVERAGE, '4': SeverityChoices.HIGH, '5': SeverityChoices.DISASTER}
NETBOX_TAG = 'netbox'
CF_HOSTID = 'zabbix_hostid'


class ZabbixError(Exception):
    pass


def api_url(url):
    """'http://zbx' / 'http://zbx/zabbix/' -> thêm đuôi api_jsonrpc.php."""
    url = (url or '').strip()
    if url and not url.rstrip('/').endswith('api_jsonrpc.php'):
        url = url.rstrip('/') + '/api_jsonrpc.php'
    return url


def config():
    """Cấu hình đang dùng: giao diện (ZabbixSettings) nếu đã lưu, không thì .env. Không bao giờ có IP mặc định."""
    from .models import ZabbixSettings
    try:
        row = ZabbixSettings.objects.filter(pk=1).first()
    except Exception:                       # bảng chưa migrate
        row = None
    if row is not None:
        try:
            token = row.get_token()
        except ValueError:
            token = ''
        url = api_url(row.url)
        return {'source': 'settings', 'enabled': row.enabled and bool(url and token), 'url': url, 'token': token,
                'web_url': (row.web_url or re.sub(r'/api_jsonrpc\.php$', '', url)).rstrip('/'),
                'verify_tls': row.verify_tls, 'timeout': row.timeout or 20, 'pull_problems': row.pull_problems}
    url = api_url(os.environ.get('ZABBIX_URL', ''))
    token = os.environ.get('ZABBIX_API_TOKEN', '')
    return {'source': 'env', 'enabled': bool(url and token), 'url': url, 'token': token,
            'web_url': (os.environ.get('ZABBIX_WEB_URL') or re.sub(r'/api_jsonrpc\.php$', '', url)).rstrip('/'),
            'verify_tls': True, 'timeout': 20, 'pull_problems': True}


def configured():
    return config()['enabled']


class ZabbixAPI:
    def __init__(self, url=None, token=None, timeout=None, verify_tls=None):
        cfg = config()
        self.url = api_url(url) if url else cfg['url']
        self.token = token if token is not None else (cfg['token'] if (cfg['enabled'] or url) else '')
        self.timeout = timeout or cfg['timeout']
        self.verify_tls = cfg['verify_tls'] if verify_tls is None else verify_tls
        self._id = 0
        self._version = None

    @property
    def configured(self):
        return bool(self.url and self.token)

    @property
    def version(self):
        if self._version is None:
            self._version = str(self._raw('apiinfo.version', {}, auth=False))
        return self._version

    def _legacy_auth(self):
        """Zabbix < 6.4 nhận token trong trường "auth" của body, từ 6.4 dùng header Authorization: Bearer."""
        try:
            major, minor = (int(x) for x in self.version.split('.')[:2])
        except ValueError:
            return False
        return (major, minor) < (6, 4)

    def _raw(self, method, params, auth=True):
        self._id += 1
        headers = {'Content-Type': 'application/json-rpc'}
        body = {'jsonrpc': '2.0', 'method': method, 'params': params or {}, 'id': self._id}
        if auth and self.token:
            if self._legacy_auth():
                body['auth'] = self.token
            else:
                headers['Authorization'] = f'Bearer {self.token}'
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=headers)
        ctx = None
        if self.url.startswith('https') and not self.verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        # không đi qua proxy hệ thống: Zabbix là máy nội bộ
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=self.timeout) as r:
            data = json.load(r)
        if 'error' in data:
            err = data['error']
            raise ZabbixError(f"{method}: {err.get('message')} {err.get('data', '')}".strip())
        return data['result']

    def call(self, method, params=None):
        return self._raw(method, params, auth=method != 'apiinfo.version')


def test_connection(api=None):
    """Thử kết nối: phiên bản + số host / host group đọc được (token đúng & đủ quyền đọc). Trả dict."""
    api = api or ZabbixAPI()
    out = {'ok': False, 'version': '', 'hosts': 0, 'groups': 0, 'error': ''}
    if not api.url:
        out['error'] = 'API URL is empty'
        return out
    try:
        out['version'] = api.version
        if not api.token:
            out['error'] = 'API token is empty'
            return out
        out['hosts'] = int(api.call('host.get', {'countOutput': True}))
        out['groups'] = int(api.call('hostgroup.get', {'countOutput': True}))
        out['ok'] = True
        if not out['hosts']:
            out['error'] = 'Connected, but the token sees 0 hosts (check the user role / host group permissions)'
    except Exception as exc:
        out['error'] = str(exc)[:500]
    return out


def object_tag(obj):
    return f'{obj._meta.app_label}.{obj._meta.model_name}:{obj.pk}'


def resolve_host(zhost):
    """Host Zabbix -> Device / VM của NetBox (custom field zabbix_hostid, tag netbox, rồi theo tên)."""
    if zhost.get('hostid'):
        flt = {f'custom_field_data__{CF_HOSTID}': str(zhost['hostid'])}
        obj = Device.objects.filter(**flt).first() or VirtualMachine.objects.filter(**flt).first()
        if obj:
            return obj
    for tag in zhost.get('tags') or []:
        if tag.get('tag') == NETBOX_TAG and ':' in tag.get('value', ''):
            label, pk = tag['value'].split(':', 1)
            model = {'dcim.device': Device, 'virtualization.virtualmachine': VirtualMachine}.get(label)
            if model and pk.isdigit():
                obj = model.objects.filter(pk=int(pk)).first()
                if obj:
                    return obj
    for name in (zhost.get('host'), zhost.get('name')):
        if not name:
            continue
        obj = Device.objects.filter(name=name).first() or VirtualMachine.objects.filter(name=name).first()
        if obj:
            return obj
    return None


def pull_problems(now, log):
    """Đồng bộ problem đang mở của Zabbix vào NetBox. Trả về events [("problem"|"recovery", Problem)]."""
    cfg = config()
    if not cfg['enabled'] or not cfg['pull_problems']:
        return []
    api = ZabbixAPI()
    try:
        zprobs = api.call('problem.get', {'output': ['eventid', 'objectid', 'name', 'severity', 'clock',
                                                     'acknowledged', 'opdata'],
                                          'recent': False, 'sortfield': ['eventid'], 'sortorder': 'DESC',
                                          'limit': 500})
        hosts_by_event = {}
        if zprobs:
            evs = api.call('event.get', {'eventids': [p['eventid'] for p in zprobs], 'output': ['eventid'],
                                         'selectHosts': ['hostid', 'host', 'name']})
            hostids = {h['hostid'] for e in evs for h in e.get('hosts', [])}
            zhosts = {h['hostid']: h for h in api.call('host.get', {'hostids': list(hostids),
                                                                     'output': ['hostid', 'host', 'name'],
                                                                     'selectTags': 'extend'})} if hostids else {}
            for e in evs:
                if e.get('hosts'):
                    hosts_by_event[e['eventid']] = zhosts.get(e['hosts'][0]['hostid'], e['hosts'][0])
    except Exception as exc:
        if now.minute % 10 == 0:                 # chỉ nhắc mỗi 10 phút, tránh mỗi phút một job lỗi
            log.append(('warning', f'Zabbix API lỗi: {exc}', None))
        return []

    events, seen, unmapped = [], set(), set()
    open_nb = {p.item_key: p for p in Problem.objects.filter(item_key__startswith=PREFIX, resolved__isnull=True)}
    host_cache = {}
    for zp in zprobs:
        key = f"{PREFIX}{zp['eventid']}"
        seen.add(key)
        zh = hosts_by_event.get(zp['eventid'])
        if not zh:
            continue
        if zh['hostid'] not in host_cache:
            host_cache[zh['hostid']] = resolve_host(zh)
        host = host_cache[zh['hostid']]
        if host is None:
            unmapped.add(zh.get('name') or zh.get('host'))
            continue
        prob = open_nb.get(key)
        if prob is None:
            prob = Problem(
                object_type=ContentType.objects.get_for_model(host), object_id=host.pk, object_repr=str(host)[:200],
                item_key=key, name=f"[Zabbix] {zp['name']}"[:300], severity=SEVERITY.get(zp['severity'], 'info'),
                started=datetime.fromtimestamp(int(zp['clock']), dt_tz.utc),
                opdata=(f"Zabbix · {zh.get('name') or zh.get('host')}" + (f" · {zp['opdata']}" if zp.get('opdata') else ''))[:300],
            )
            if zp.get('acknowledged') == '1':
                prob.acknowledged, prob.ack_time, prob.ack_comment = True, now, 'Acknowledged in Zabbix'
            prob.save()
            events.append(('problem', prob))
        elif zp.get('acknowledged') == '1' and not prob.acknowledged:
            prob.snapshot()
            prob.acknowledged, prob.ack_time = True, now
            prob.ack_comment = (prob.ack_comment + '\n' if prob.ack_comment else '') + 'Acknowledged in Zabbix'
            prob.save()
    for key, prob in open_nb.items():
        if key not in seen:
            prob.snapshot()
            prob.resolved = now
            prob.save()
            events.append(('recovery', prob))
    if unmapped and now.minute % 10 == 0:
        log.append(('warning', 'Zabbix: không tìm thấy host tương ứng trong NetBox cho '
                    + ', '.join(sorted(unmapped)[:10]), None))
    return events


def acknowledge(problem, user, comment):
    """Acknowledge trong NetBox -> acknowledge luôn event trên Zabbix (nếu là problem từ Zabbix)."""
    if not problem.item_key.startswith(PREFIX):
        return None
    api = ZabbixAPI()
    if not api.configured:
        return 'Zabbix connection not configured: acknowledged in NetBox only'
    eventid = problem.item_key[len(PREFIX):]
    try:
        params = {'eventids': [eventid], 'action': 2}
        msg = f'[NetBox · {user}] {comment}'.strip() if comment else ''
        if msg:
            params.update(action=2 | 4, message=msg[:2000])
        api.call('event.acknowledge', params)
        return None
    except Exception as exc:
        return f'Zabbix acknowledge failed: {exc}'


def host_link(host):
    from urllib.parse import quote
    web = config()['web_url']
    return f'{web}/zabbix.php?action=search&search={quote(host.name)}' if host and web else ''
