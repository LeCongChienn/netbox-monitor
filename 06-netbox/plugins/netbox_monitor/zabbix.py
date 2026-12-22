"""Tích hợp 2 chiều với Zabbix (stack 07-zabbix) qua JSON-RPC API.

  NetBox -> Zabbix : script "Zabbix: đồng bộ host" (scripts/zabbix_sync.py) tạo / cập nhật host cho Device/VM gắn tag
                     "zabbix" (interface SNMP/agent theo mon_method, host group theo Site / Role, template theo platform)
  Zabbix -> NetBox : mỗi phút HealthCheck gọi pull_problems(): problem đang mở trên Zabbix hiện thành Problem trong
                     NetBox (item_key "zabbix:<eventid>"), đóng khi Zabbix hồi phục, acknowledge đồng bộ cả hai chiều.

Cấu hình trong 06-netbox/.env:
  ZABBIX_URL        http://<IP/tên Zabbix>:<cổng>/api_jsonrpc.php (bắt buộc nếu dùng Zabbix, không có mặc định)
  ZABBIX_API_TOKEN  token tạo ở Zabbix: User settings -> API tokens (khuyên dùng)
  ZABBIX_WEB_URL    link "Mở trên Zabbix" (mặc định: ZABBIX_URL bỏ đuôi /api_jsonrpc.php)
Host Zabbix được nối với NetBox bằng tag netbox = "dcim.device:<id>" / "virtualization.virtualmachine:<id>"
(hoặc trùng tên host nếu chưa có tag).
"""
import json
import os
import re
import urllib.request
from datetime import datetime, timezone as dt_tz

from django.contrib.contenttypes.models import ContentType

from dcim.models import Device
from virtualization.models import VirtualMachine

from .choices import SeverityChoices
from .models import Problem

# Không mặc định IP nào: thiếu ZABBIX_URL (hoặc token) = tích hợp Zabbix tắt (ZabbixAPI.configured = False)
ZABBIX_URL = os.environ.get('ZABBIX_URL', '').strip()
ZABBIX_TOKEN = os.environ.get('ZABBIX_API_TOKEN', '')
ZABBIX_WEB_URL = (os.environ.get('ZABBIX_WEB_URL') or re.sub(r'/api_jsonrpc\.php$', '', ZABBIX_URL)).rstrip('/')
PREFIX = 'zabbix:'
SEVERITY = {'0': SeverityChoices.INFO, '1': SeverityChoices.INFO, '2': SeverityChoices.WARNING,
            '3': SeverityChoices.AVERAGE, '4': SeverityChoices.HIGH, '5': SeverityChoices.DISASTER}
NETBOX_TAG = 'netbox'


class ZabbixError(Exception):
    pass


class ZabbixAPI:
    def __init__(self, url=None, token=None, timeout=15):
        self.url = url or ZABBIX_URL
        self.token = token if token is not None else ZABBIX_TOKEN
        self.timeout = timeout
        self._id = 0

    @property
    def configured(self):
        return bool(self.url and self.token)

    def call(self, method, params=None):
        self._id += 1
        headers = {'Content-Type': 'application/json-rpc'}
        if self.token and method != 'apiinfo.version':
            headers['Authorization'] = f'Bearer {self.token}'
        body = json.dumps({'jsonrpc': '2.0', 'method': method, 'params': params or {}, 'id': self._id}).encode()
        req = urllib.request.Request(self.url, data=body, headers=headers)
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            data = json.load(r)
        if 'error' in data:
            err = data['error']
            raise ZabbixError(f"{method}: {err.get('message')} {err.get('data', '')}".strip())
        return data['result']


def object_tag(obj):
    return f'{obj._meta.app_label}.{obj._meta.model_name}:{obj.pk}'


def resolve_host(zhost):
    """Host Zabbix -> Device / VM của NetBox (theo tag netbox, không có thì theo tên)."""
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
    api = ZabbixAPI()
    if not api.configured:
        return []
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
        return 'ZABBIX_API_TOKEN not configured: acknowledged in NetBox only'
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
    return f'{ZABBIX_WEB_URL}/zabbix.php?action=search&search={quote(host.name)}' if host else ''
