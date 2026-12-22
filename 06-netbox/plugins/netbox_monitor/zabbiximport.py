"""Zabbix import: đọc host trên Zabbix CÓ SẴN của công ty (CHỈ ĐỌC, token quyền đọc là đủ) -> NetBox.

Lấy từ Zabbix (host.get + item.get + usermacro.get, không gọi hàm ghi nào của Zabbix):
  - host: tên hiển thị, trạng thái, host group, template, tag, interface Zabbix (agent / SNMP / IPMI / JMX + IP)
  - inventory của host (nếu bật inventory): loại, hãng, model, serial, asset tag, OS, MAC…
  - giá trị mới nhất của item: tên máy, OS (system.sw.os / sysDescr), hãng / model / serial (system.hw.*),
    sysObjectID, số CPU, RAM, dung lượng ổ (vfs.fs.size[*,total]), interface mạng (net.if.*: tên, alias,
    tốc độ, loại, trạng thái), MAC (system.hw.macaddr), hàng xóm LLDP / CDP (item có 'lldp' / 'cdp' trong key),
    VMware VM (cluster, hypervisor, vCPU, RAM)
Ghi vào NetBox (nguyên tắc như Scan: chỉ THÊM / ĐIỀN chỗ trống, không xoá gì, snapshot() + save() -> changelog):
  - Device hoặc VM (VM khi host group / template / phần cứng ảo cho biết là máy ảo), site theo host group
    "Site/<tên>" hoặc site mặc định, role theo host group "Role/<tên>" hoặc đoán từ template / tên.
  - Manufacturer + Device type thật (thay loại tạm), Platform, serial, asset tag, vCPU / RAM / disk của VM.
  - Interface + MAC + IP (IP của interface Zabbix; mask theo Prefix có sẵn, không có thì /32), Primary IPv4,
    OOB IP = IP interface IPMI.
  - Cable từ hàng xóm LLDP / CDP (khi cả 2 interface có trong NetBox và còn trống) - dùng netsync.apply_neighbors.
  - Custom field zabbix_hostid (lần sau nhận lại đúng máy dù đổi tên), tag zabbix-import + discovered.
  - Tuỳ chọn: chép SNMP credential của host SNMP (community / v3, macro dạng Text) sang SNMP credentials của NetBox
    -> Scan đọc được LLDP / bảng MAC của switch để nối cable.
  - Tuỳ chọn: dựng Network map cho mỗi site có máy (netmap_apply.build_from_netbox).
Máy có sẵn trong NetBox: nhận theo zabbix_hostid -> tên -> IP. Tên / site / role / ghi chú của máy có sẵn không đổi.
"""
import ipaddress
import re
from collections import Counter, defaultdict
from types import SimpleNamespace

from django.db import transaction
from django.utils import timezone
from django.utils.text import slugify

from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Platform, Site
from extras.models import Tag
from ipam.models import IPAddress, Prefix
from virtualization.models import Cluster, ClusterType, VirtualMachine, VMInterface

from . import inventory, netsync
from .zabbix import CF_HOSTID

TAG_IMPORT, TAG_DISCOVERED = 'zabbix-import', 'discovered'
IF_AGENT, IF_SNMP, IF_IPMI, IF_JMX = '1', '2', '3', '4'
ITEM_KEYS = ('system.*', 'vm.memory.size*', 'vfs.fs.size*', 'vfs.fs.dependent.size*', 'net.if.*', '*lldp*', '*cdp*',
             'vmware.vm.cluster.name*', 'vmware.vm.hv.name*', 'vmware.vm.cpu.num*', 'vmware.vm.memory.size[*',
             'vmware.vm.uuid*', 'hw.*', 'sensor.*serial*')
CHUNK = 50
MAX_HOSTS = 5000
VM_HW = re.compile(r'vmware virtual|virtual machine|kvm|qemu|virtualbox|hvm domu|bochs|xen|hyper-v|parallels', re.I)
VM_TPL = re.compile(r'vmware guest|vmware vm|hyper-?v.*(vm|guest)|proxmox.*(vm|guest|lxc)|kvm guest|nutanix vm', re.I)
# loại interface SNMP (ifType): ảo / LAG / bỏ qua
IFTYPE_VIRTUAL = {'1', '24', '53', '131', '135', '136', '150', '166', '209'}    # other, loopback, propVirtual, tunnel…
IFTYPE_LAG = {'161'}
SKIP_IF = re.compile(r'^(lo|loopback pseudo|null\d*|isatap|teredo|6to4|.*wfp |.*qos packet|.*kernel debug|'
                     r'.*miniport|.*pseudo-interface)', re.I)
VENDOR_HINTS = [(r'cisco', 'Cisco'), (r'juniper|junos', 'Juniper'), (r'mikrotik|routeros', 'MikroTik'),
                (r'aruba', 'Aruba'), (r'\bhpe\b|hewlett packard enterprise|comware|procurve', 'HPE'),
                (r'fortinet|fortigate|fortios', 'Fortinet'), (r'palo ?alto|pan-os', 'Palo Alto Networks'),
                (r'huawei', 'Huawei'), (r'arista', 'Arista'), (r'ubiquiti|unifi|edgeos', 'Ubiquiti'),
                (r'tp-?link', 'TP-Link'), (r'dell', 'Dell'), (r'lenovo', 'Lenovo'), (r'supermicro', 'Supermicro'),
                (r'synology', 'Synology'), (r'qnap', 'QNAP'), (r'\bapc\b', 'APC'), (r'netapp', 'NetApp'),
                (r'check ?point', 'Check Point'), (r'sophos', 'Sophos'), (r'zyxel', 'Zyxel'), (r'd-?link', 'D-Link'),
                (r'brocade', 'Brocade'), (r'extreme', 'Extreme Networks'), (r'ruckus', 'Ruckus'),
                (r'\bf5\b|big-?ip', 'F5'), (r'vmware', 'VMware')]
# (regex trên OS / template / sysDescr, tên Platform tạo mới, từ khoá tìm Platform có sẵn)
PLATFORMS = [
    (r'windows', 'Windows', ('windows',)),
    (r'esxi|vmware esx', 'VMware ESXi', ('esxi',)),
    (r'proxmox', 'Proxmox VE', ('proxmox',)),
    (r'nx-?os|nexus', 'Cisco NX-OS', ('nx-os', 'nxos')),
    (r'ios[- ]?xr', 'Cisco IOS XR', ('ios-xr', 'iosxr')),
    (r'ios[- ]?xe', 'Cisco IOS XE', ('ios-xe', 'iosxe')),
    (r'cisco.*(ios|catalyst)|\bios\b.*cisco|cisco ios', 'Cisco IOS', ('cisco-ios', 'ios')),
    (r'cisco asa|adaptive security', 'Cisco ASA', ('asa',)),
    (r'junos|juniper', 'Juniper Junos', ('junos',)),
    (r'routeros|mikrotik', 'MikroTik RouterOS', ('routeros',)),
    (r'fortios|fortigate', 'FortiOS', ('fortios',)),
    (r'pan-?os|palo ?alto', 'PAN-OS', ('pan-os', 'panos')),
    (r'arista|\beos\b', 'Arista EOS', ('eos',)),
    (r'comware', 'HPE Comware', ('comware',)),
    (r'aruba ?os|arubaos', 'ArubaOS', ('aruba',)),
    (r'procurve', 'HP ProCurve', ('procurve',)),
    (r'huawei|\bvrp\b', 'Huawei VRP', ('vrp', 'huawei')),
    (r'pfsense', 'pfSense', ('pfsense',)),
    (r'opnsense', 'OPNsense', ('opnsense',)),
    (r'synology|\bdsm\b', 'Synology DSM', ('synology', 'dsm')),
    (r'freebsd', 'FreeBSD', ('freebsd',)),
    (r'ubuntu', 'Ubuntu', ('ubuntu',)),
    (r'debian', 'Debian', ('debian',)),
    (r'red ?hat|rhel', 'Red Hat Enterprise Linux', ('rhel', 'redhat', 'red-hat')),
    (r'centos', 'CentOS', ('centos',)),
    (r'rocky', 'Rocky Linux', ('rocky',)),
    (r'alma', 'AlmaLinux', ('alma',)),
    (r'suse|sles', 'SUSE Linux', ('suse', 'sles')),
    (r'oracle linux', 'Oracle Linux', ('oracle',)),
    (r'linux', 'Linux', ('linux',)),
]
V3_LEVEL = {'0': 'noAuthNoPriv', '1': 'authNoPriv', '2': 'authPriv'}
V3_AUTH = {'0': 'MD5', '1': 'SHA', '2': 'SHA224', '3': 'SHA256', '4': 'SHA384', '5': 'SHA512'}
V3_PRIV = {'0': 'DES', '1': 'AES', '2': 'AES192', '3': 'AES256', '4': 'AES192', '5': 'AES256'}


def _arg(key):
    """'net.if.in["eth0",bytes]' -> ['eth0', 'bytes']."""
    m = re.search(r'\[(.*)\]$', key or '')
    if not m:
        return []
    return [a.strip().strip('"') for a in re.findall(r'"[^"]*"|[^,]+', m.group(1))]


def _num(v):
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None


def _clean(v, n=200):
    return re.sub(r'\s+', ' ', str(v or '')).strip()[:n]


def _mac(v):
    s = re.sub(r'[^0-9A-Fa-f]', '', str(v or ''))
    if len(s) != 12 or s in ('000000000000', 'FFFFFFFFFFFF', 'ffffffffffff'):
        return ''
    return ':'.join(s[i:i + 2] for i in range(0, 12, 2)).upper()


def _ip(v):
    try:
        ip = ipaddress.ip_address(str(v or '').strip())
    except ValueError:
        return ''
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
        return ''
    return str(ip)


# ----------------------------------------------------------------------------------------------- đọc Zabbix
def fetch(api, opts, log):
    """Đọc mọi thứ cần từ Zabbix (chỉ các hàm *.get). Trả SimpleNamespace(hosts, items, macros, version)."""
    ver = api.version
    major_minor = tuple(int(x) for x in re.findall(r'\d+', ver)[:2]) or (0, 0)
    groups = api.call('hostgroup.get', {'output': ['groupid', 'name']})
    inc = re.compile(opts.groups, re.I) if opts.groups else None
    exc = re.compile(opts.exclude, re.I) if opts.exclude else None
    gids = [g['groupid'] for g in groups if (inc is None or inc.search(g['name']))]
    if inc is not None and not gids:
        log('warning', f'Không có host group nào khớp "{opts.groups}" ({len(groups)} group trên Zabbix)')
        return SimpleNamespace(hosts=[], items={}, macros={}, version=ver, groups=groups)
    sel_groups = 'selectHostGroups' if major_minor >= (6, 2) else 'selectGroups'
    params = {'output': ['hostid', 'host', 'name', 'status', 'description', 'flags'],
              'selectInterfaces': ['interfaceid', 'ip', 'dns', 'useip', 'type', 'main', 'port', 'details'],
              'selectInventory': 'extend', sel_groups: ['groupid', 'name'],
              'selectParentTemplates': ['templateid', 'name'], 'selectTags': ['tag', 'value'],
              'selectMacros': ['macro', 'value', 'type'], 'sortfield': 'name', 'limit': MAX_HOSTS}
    if inc is not None:
        params['groupids'] = gids
    if not opts.include_disabled:
        params['filter'] = {'status': '0'}
    hosts = api.call('host.get', params)
    for h in hosts:
        h['groups'] = h.pop('hostgroups', None) or h.get('groups') or []
        if not isinstance(h.get('inventory'), dict):
            h['inventory'] = {}
    if exc is not None:
        hosts = [h for h in hosts if not exc.search(h.get('name') or h['host'])
                 and not any(exc.search(g['name']) for g in h['groups'])]
    items = defaultdict(list)
    ids = [h['hostid'] for h in hosts]
    for i in range(0, len(ids), CHUNK):
        rows = api.call('item.get', {
            'hostids': ids[i:i + CHUNK], 'output': ['hostid', 'key_', 'name', 'lastvalue', 'units', 'value_type'],
            'search': {'key_': list(ITEM_KEYS)}, 'searchByAny': True, 'searchWildcardsEnabled': True,
            'filter': {'status': '0'}})
        for r in rows:
            items[r['hostid']].append(r)
    macros = {'global': {}, 'template': {}}
    if opts.snmp_credentials and any(i.get('type') == IF_SNMP for h in hosts for i in h['interfaces']):
        for m in api.call('usermacro.get', {'globalmacro': True, 'output': ['macro', 'value', 'type']}):
            if str(m.get('type', '0')) == '0':
                macros['global'][m['macro']] = m.get('value', '')
        tids = sorted({t['templateid'] for h in hosts for t in h.get('parentTemplates') or []})
        if tids:
            for m in api.call('usermacro.get', {'templateids': tids, 'output': ['hostid', 'macro', 'value', 'type']}):
                if str(m.get('type', '0')) == '0':
                    macros['template'].setdefault(m['hostid'], {})[m['macro']] = m.get('value', '')
    return SimpleNamespace(hosts=hosts, items=items, macros=macros, version=ver, groups=groups)


# ----------------------------------------------------------------------------------------------- phân tích 1 host
class HostFacts:
    """Mọi thông tin rút ra từ 1 host Zabbix (chưa đụng NetBox)."""

    def __init__(self, zh, items):
        self.zh = zh
        self.hostid = str(zh['hostid'])
        self.inv = {k: _clean(v, 500) for k, v in (zh.get('inventory') or {}).items() if v not in (None, '')}
        self.groups = [g['name'] for g in zh.get('groups') or []]
        self.templates = [t['name'] for t in zh.get('parentTemplates') or []]
        self.items = items
        self.by_key = {}
        for it in items:
            self.by_key.setdefault(it['key_'], it)
        self.name = self._name()
        self.interfaces, self.ifname_by_idx = self._interfaces()
        self.neighbors = self._neighbors()

    # ---- tra item
    def val(self, *keys):
        """Giá trị mới nhất của item đầu tiên có giá trị. Key có '*' = tiền tố."""
        for k in keys:
            if k.endswith('*'):
                for key, it in self.by_key.items():
                    if key.startswith(k[:-1]) and str(it.get('lastvalue') or '').strip():
                        return str(it['lastvalue']).strip()
            else:
                it = self.by_key.get(k)
                if it and str(it.get('lastvalue') or '').strip():
                    return str(it['lastvalue']).strip()
                for key, it in self.by_key.items():        # system.descr[sysDescr.0] khi hỏi system.descr
                    if '[' not in k and key.startswith(k + '[') and str(it.get('lastvalue') or '').strip():
                        return str(it['lastvalue']).strip()
        return ''

    def _name(self):
        raw = self.zh.get('name') or self.zh['host']
        return re.sub(r'[^\w.\- ()]', '-', raw).strip()[:64] or f"zabbix-{self.hostid}"

    # ---- thông tin máy
    @property
    def os_text(self):
        return ' '.join(x for x in (self.inv.get('os_full'), self.inv.get('os'), self.inv.get('os_short'),
                                    self.val('system.sw.os', 'system.sw.os[*', 'system.uname', 'system.descr',
                                             'system.sw.os.get*')) if x)

    @property
    def text(self):
        """Mọi chữ gợi ý loại máy (template, group, OS, loại inventory, tên)."""
        return ' '.join([*self.templates, *self.groups, self.os_text, self.inv.get('type', ''),
                         self.inv.get('type_full', ''), self.name])

    @property
    def vendor(self):
        v = self.inv.get('vendor') or self.val('system.hw.manufacturer', 'system.hw.vendor',
                                                'system.hw.chassis[vendor]')
        if not v:
            from .snmpinv import vendor_from_oid
            v = vendor_from_oid(self.val('system.objectid', 'system.objectid[*'))
        if not v:
            text = ' '.join([*self.templates, self.os_text])
            for rx, name in VENDOR_HINTS:
                if re.search(rx, text, re.I):
                    return name
        return netsync.norm_vendor(v)[:100]

    @property
    def model(self):
        return _clean(self.inv.get('model') or self.val('system.hw.model', 'system.hw.chassis[model]')
                      or self.inv.get('hardware'), 100)

    @property
    def serial(self):
        s = self.inv.get('serialno_a') or self.val('system.hw.serialnumber', 'system.hw.chassis[serial]',
                                                    'system.hw.serial')
        s = _clean(s, 50)
        return '' if re.fullmatch(r'(?i)(none|n/?a|to be filled.*|default string|0+|vmware-.*)', s) else s

    @property
    def is_vm(self):
        hw = ' '.join([self.model, self.vendor, self.val('system.hw.chassis[type]', 'system.hw.chassis[full]'),
                       self.inv.get('type', ''), self.inv.get('hardware', '')])
        return bool(VM_TPL.search(' '.join(self.templates)) or VM_HW.search(hw)
                    or any(k.startswith('vmware.vm.') for k in self.by_key))

    def resources(self):
        ncpu = _num(self.val('system.cpu.num', 'system.cpu.num[*', 'vmware.vm.cpu.num*'))
        mem = _num(self.val('vm.memory.size[total]', 'vmware.vm.memory.size[*'))
        disk = 0.0
        seen = set()
        for key, it in self.by_key.items():
            a = _arg(key)
            if key.startswith(('vfs.fs.size[', 'vfs.fs.dependent.size[')) and len(a) >= 2 and a[1] == 'total':
                v = _num(it.get('lastvalue'))
                if v and a[0] not in seen and not re.match(r'^(/boot|/snap|/run|/dev|/sys|/proc)', a[0]):
                    seen.add(a[0])
                    disk += v
        return {'ncpu': int(ncpu) if ncpu else None, 'mem_mb': int(mem / 1048576) if mem else None,
                'disk_mb': int(disk / 1000000) if disk else None}

    def summary(self):
        r = self.resources()
        bits = [self.os_text.split(' (')[0][:60] if self.os_text else '']
        if r['ncpu']:
            bits.append(f"{r['ncpu']} CPU")
        if r['mem_mb']:
            bits.append(f"{r['mem_mb'] / 1024:.0f} GiB RAM")
        if r['disk_mb']:
            bits.append(f"{r['disk_mb'] / 1000:.0f} GB disk")
        return ' · '.join(b for b in bits if b)

    # ---- interface mạng từ item net.if.*
    def _interfaces(self):
        ifs, by_idx = {}, {}
        rx = re.compile(r'^Interface\s+(.+?)(?:\(([^()]*)\))?\s*:\s', re.I)
        for key, it in self.by_key.items():
            if not key.startswith('net.if.') or key.startswith(('net.if.discovery', 'net.if.total')):
                continue
            m = rx.match(it.get('name') or '')
            args = _arg(key)
            name = (m.group(1).strip() if m else '') or (args[0] if args else '')
            if not name or re.fullmatch(r'\{.*\}|if\w+\.\d+|\d+', name) or SKIP_IF.match(name):
                continue
            name = name[:64]
            info = ifs.setdefault(name, {'mac': '', 'ips': [], 'speed': None, 'physical': True, 'enabled': True,
                                         'alias': ''})
            if m and m.group(2):
                info['alias'] = m.group(2)[:200]
            idx = re.search(r'\.(\d+)$', args[0]) if args else None
            if idx:
                by_idx[idx.group(1)] = name
            v = str(it.get('lastvalue') or '').strip()
            if key.startswith('net.if.speed') and _num(v):
                bps = _num(v) * (1000000 if (it.get('units') or '').lower() in ('mbps', 'mb') else 1)
                if bps >= 1000000:
                    info['speed'] = int(bps / 1000000)                     # Mbps (inventory.apply đổi sang Kbps)
            elif key.startswith('net.if.type') and v:
                info['physical'] = v not in IFTYPE_VIRTUAL and v not in IFTYPE_LAG
                info['lag'] = v in IFTYPE_LAG
            elif key.startswith('net.if.status') and v:
                info['oper'] = v
            elif key.startswith(('net.if.in', 'net.if.out')) and (_num(v) or 0) > 0:
                info['traffic'] = True
        # MAC: system.hw.macaddr = "[eth0] 00:11:22:33:44:55, [eth1] ..."
        for name, mac in re.findall(r'\[([^\]]+)\]\s*([0-9A-Fa-f:.-]{12,17})', self.val('system.hw.macaddr*')):
            if name in ifs or not SKIP_IF.match(name):
                ifs.setdefault(name[:64], {'mac': '', 'ips': [], 'speed': None, 'physical': True, 'enabled': True,
                                           'alias': ''})['mac'] = _mac(mac)
        for name, info in ifs.items():
            if re.match(r'^(vlan|vl\d|po\d|port-channel|bond|br\d|br-|bridge|virbr|docker|veth|tun|tap|vmnet|'
                        r'vethernet|loopback|lo\d|nve|vxlan|ppp|wg\d)', name, re.I):
                info['physical'] = False
        return ifs, by_idx

    # ---- hàng xóm LLDP / CDP từ item (template tự viết / cộng đồng; template chuẩn của Zabbix thường không có)
    def _neighbors(self):
        rows = defaultdict(dict)
        for key, it in self.by_key.items():
            low = f"{key} {it.get('name', '')}".lower()
            proto = 'lldp' if 'lldp' in low else 'cdp' if 'cdp' in low else None
            if not proto:
                continue
            v = _clean(it.get('lastvalue'), 100)
            if not v:
                continue
            args = _arg(key)
            idx = args[0] if args else (it.get('name') or '').split(':')[0]
            if re.search(r'rem\w*.?sys\w*.?name|remote (system|device) ?name|neighbou?r.*(name|device id)|'
                         r'cdpcachedeviceid|device.?id', low):
                field = 'name'
            elif re.search(r'rem\w*.?port.?desc|remote port desc', low):
                field = 'port_descr'
            elif re.search(r'rem\w*.?port|remote port|neighbou?r.*port|cdpcachedeviceport', low):
                field = 'port'
            elif re.search(r'rem\w*.?man\w*.?addr|management address|cdpcacheaddress', low):
                field = 'mgmt_ip'
            elif re.search(r'loc\w*.?port|local port|local interface', low):
                field = 'local'
            else:
                continue
            rows[(proto, idx)][field] = v
            rows[(proto, idx)].setdefault('_name', it.get('name') or '')
        out = []
        for (proto, idx), r in rows.items():
            if not r.get('name'):
                continue
            local = r.get('local', '')
            if not local:
                parts = idx.split('.')
                if len(parts) >= 3:                       # lldpRemTable: timeMark.localPortNum.remIndex
                    local = self.ifname_by_idx.get(parts[-2], '')
                elif len(parts) == 2:                     # cdpCacheTable: ifIndex.deviceIndex
                    local = self.ifname_by_idx.get(parts[0], '')
                if not local:
                    m = re.match(r'^(?:LLDP|CDP)?\s*(?:port|interface)?\s*([A-Za-z][\w/.:-]*\d)\b', r['_name'], re.I)
                    local = m.group(1) if m else ''
            if local:
                out.append({'local': local, 'name': r['name'].split('.')[0] if proto == 'cdp' else r['name'],
                            'port': r.get('port', ''), 'port_descr': r.get('port_descr', ''), 'proto': proto,
                            'mgmt_ip': _ip(r.get('mgmt_ip'))})
        return out

    # ---- IP của host (interface Zabbix)
    def addresses(self):
        """[(ip, loại interface Zabbix, main)], bỏ trùng; IPMI riêng."""
        out, seen = [], set()
        for i in sorted(self.zh.get('interfaces') or [], key=lambda x: (x.get('main') != '1', x.get('type'))):
            ip = _ip(i.get('ip')) if str(i.get('useip', '1')) == '1' or i.get('ip') else ''
            if ip and (ip, i.get('type')) not in seen:
                seen.add((ip, i.get('type')))
                out.append((ip, i.get('type'), i.get('main') == '1'))
        return out


# ----------------------------------------------------------------------------------------------- ghi NetBox
class Importer:
    def __init__(self, data, opts, log, user=None):
        self.data, self.opts, self.log, self.user = data, opts, log, user
        self.stats = Counter()
        self.sites = {}
        self.touched_sites = set()
        self.objects = []               # (obj, facts)
        self.now = timezone.now()
        self.tag_import, _ = Tag.objects.get_or_create(slug=TAG_IMPORT, defaults={
            'name': TAG_IMPORT, 'color': 'd32f2f', 'description': 'Tạo / cập nhật bởi Zabbix import'})
        self.tag_disc, _ = Tag.objects.get_or_create(slug=TAG_DISCOVERED, defaults={
            'name': TAG_DISCOVERED, 'color': '2196f3', 'description': 'Tạo tự động bởi Scan'})
        self.prefixes = [(ipaddress.ip_network(str(p.prefix), strict=False), p) for p in Prefix.objects.all().only('prefix')]

    # ---- tra / tạo đối tượng phụ
    def site_for(self, f):
        for g in f.groups:
            m = re.match(r'^(?:sites?|locations?|dc|datacenters?)\s*[/:]\s*([^/]+)', g, re.I)
            if m:
                return self._site(m.group(1).strip())
        if self.opts.site:
            return self.opts.site
        return Site.objects.order_by('pk').first() or self._site('Zabbix')

    def _site(self, name):
        key = name.lower()
        if key not in self.sites:
            site = Site.objects.filter(name__iexact=name).first() or Site.objects.filter(slug=slugify(name)).first()
            if site is None:
                site = Site(name=name[:100], slug=slugify(name)[:100] or 'site', status='active',
                            description='Created by Zabbix import (host group)')
                site.full_clean()
                site.save()
                self.stats['site_created'] += 1
                self.log('success', f'Tạo site {site} (từ host group Zabbix)', site)
            self.sites[key] = site
        return self.sites[key]

    def role_for(self, f, vm=False):
        from .netmap_formats import ROLE_INFO, guess_role
        name = None
        for g in f.groups:
            m = re.match(r'^roles?\s*[/:]\s*([^/]+)', g, re.I)
            if m:
                name = m.group(1).strip()
                break
        if name:
            role = DeviceRole.objects.filter(name__iexact=name).first() or \
                DeviceRole.objects.filter(slug=slugify(name)).first()
            if role is None:
                role = DeviceRole(name=name[:100], slug=slugify(name)[:100] or 'role', color='9e9e9e', vm_role=True,
                                  description='Created by Zabbix import (host group Role/…)')
                role.full_clean()
                role.save()
                self.log('success', f'Tạo device role {role}', role)
            return role
        if re.search(r'windows (7|8|10|11)\b|workstation|desktop|laptop|notebook|macos|mac os', 
                     ' '.join([f.os_text, f.inv.get('type', ''), *f.groups]), re.I):
            slug = 'workstation'
        else:
            slug = guess_role(' '.join(f.templates), f.inv.get('type', ''), f.os_text, f.name)
        if slug not in ROLE_INFO or slug == 'network-device':
            slug = 'server' if vm or re.search(r'linux|windows|ubuntu|debian|centos|esxi|proxmox', f.text, re.I) \
                else 'network-device'
        rname, color = ROLE_INFO[slug]
        role = DeviceRole.objects.filter(slug=slug).first() or DeviceRole.objects.filter(name__iexact=rname).first()
        if role is None:
            role = DeviceRole(name=rname, slug=slug, color=color, vm_role=slug in ('server', 'workstation'),
                              description='Created by Zabbix import')
            role.full_clean()
            role.save()
            self.log('success', f'Tạo device role {role}', role)
        return role

    def platform_for(self, f):
        text = f'{f.os_text} {" ".join(f.templates)}'
        for rx, name, keys in PLATFORMS:
            if re.search(rx, text, re.I):
                for k in keys:
                    p = Platform.objects.filter(slug=k).first() or Platform.objects.filter(slug__icontains=k).first() \
                        or Platform.objects.filter(name__icontains=k).first()
                    if p:
                        return p
                p = Platform.objects.filter(name__iexact=name).first()
                if p is None:
                    p = Platform(name=name, slug=slugify(name)[:100], description='Created by Zabbix import')
                    p.full_clean()
                    p.save()
                    self.log('success', f'Tạo platform {name}', p)
                return p
        return None

    def cluster_for(self, f, site):
        name = f.val('vmware.vm.cluster.name*') or ''
        if not name and self.opts.cluster:
            return self.opts.cluster
        ctype, _ = ClusterType.objects.get_or_create(
            slug='vmware-vsphere' if name else 'zabbix-import',
            defaults={'name': 'VMware vSphere' if name else 'Zabbix import'})
        name = (name or f'Zabbix VMs · {site}')[:100]
        cl = Cluster.objects.filter(name=name).first()
        if cl is None:
            cl = Cluster(name=name, type=ctype, scope=site, status='active',
                         description='Created by Zabbix import')
            cl.full_clean()
            cl.save()
            self.log('success', f'Tạo cluster {cl}', cl)
        return cl

    def plen(self, ip):
        addr = ipaddress.ip_address(ip)
        best = None
        for net, p in self.prefixes:
            if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, p)
        return best[0].prefixlen if best else (32 if addr.version == 4 else 128)

    # ---- nhận máy có sẵn
    def find(self, f):
        flt = {f'custom_field_data__{CF_HOSTID}': f.hostid}
        obj = Device.objects.filter(**flt).first() or VirtualMachine.objects.filter(**flt).first()
        if obj:
            return obj, 'zabbix_hostid'
        for n in {f.name, f.zh['host'][:64]}:
            obj = Device.objects.filter(name__iexact=n).first() or VirtualMachine.objects.filter(name__iexact=n).first()
            if obj:
                return obj, 'name'
        for ip, _, _ in f.addresses():
            addr = IPAddress.objects.filter(address__net_host=ip).exclude(assigned_object_id=None).first()
            parent = getattr(addr.assigned_object, 'parent_object', None) if addr else None
            if isinstance(parent, (Device, VirtualMachine)):
                return parent, f'IP {ip}'
        return None, ''

    # ---- một host
    def host(self, f):
        obj, how = self.find(f)
        if obj is None and not self.opts.create_new:
            self.stats['skipped_new'] += 1
            self.log('info', f'[NEW] {f.name}: chưa có trong NetBox (bỏ qua vì tắt "Create new")')
            return None
        if obj is not None and not self.opts.update_existing:
            self.stats['skipped_existing'] += 1
            self.objects.append((obj, f))
            return obj
        created = obj is None
        if created:
            obj = self.create(f)
        else:
            self.log('info', f'[MATCH] {f.name} = {obj._meta.verbose_name} "{obj}" (theo {how})', obj)
        self.update(obj, f, created)
        self.objects.append((obj, f))
        self.touched_sites.add(obj.site_id)
        self.stats['created' if created else 'updated'] += 1
        return obj

    def create(self, f):
        vm = f.is_vm
        site = self.site_for(f)
        role = self.role_for(f, vm=vm)
        status = 'active' if f.zh.get('status', '0') == '0' else 'offline'
        common = dict(name=f.name, role=role if (not vm or role.vm_role) else None, platform=self.platform_for(f),
                      status=status, description=(f.summary() or (f.zh.get('description') or ''))[:200],
                      comments=(f'Imported from Zabbix host "{f.zh["host"]}" (hostid {f.hostid}) on '
                                f'{timezone.localtime(self.now):%Y-%m-%d %H:%M}.\n'
                                f'Host groups: {", ".join(f.groups) or "—"}\n'
                                f'Templates: {", ".join(f.templates) or "—"}'
                                + (f'\nZabbix description: {f.zh["description"]}' if f.zh.get('description') else '')))
        if vm:
            cluster = self.cluster_for(f, site)
            obj = VirtualMachine(cluster=cluster, site=site, **common)
        else:
            mfr, _ = Manufacturer.objects.get_or_create(slug='generic', defaults={'name': 'Generic'})
            dtype, _ = DeviceType.objects.get_or_create(slug='generic-discovered', defaults={
                'manufacturer': mfr, 'model': 'Thiết bị phát hiện (chưa rõ model)', 'u_height': 0})
            obj = Device(device_type=dtype, site=site, **common)
            tag = f.inv.get('asset_tag', '')[:50]
            if tag and not Device.objects.filter(asset_tag=tag).exists():
                obj.asset_tag = tag
        obj.custom_field_data[CF_HOSTID] = f.hostid
        obj.full_clean()
        obj.save()
        obj.tags.add(self.tag_import, self.tag_disc)
        self.log('success', f'[NEW] Tạo {obj._meta.verbose_name} {obj} · site {site} · '
                            f'{"role " + str(role) if obj.role_id else "không role"} · {f.summary() or "—"}', obj)
        return obj

    def update(self, obj, f, created):
        is_dev = isinstance(obj, Device)
        # zabbix_hostid + tag + platform / mô tả còn trống
        obj.refresh_from_db()
        obj.snapshot()
        diff = []
        if obj.custom_field_data.get(CF_HOSTID) != f.hostid:
            obj.custom_field_data[CF_HOSTID] = f.hostid
            diff.append('zabbix_hostid')
        if not obj.platform_id:
            p = self.platform_for(f)
            if p:
                obj.platform = p
                diff.append(f'platform={p}')
        if not obj.description and f.summary():
            obj.description = f.summary()[:200]
            diff.append('description')
        if diff:
            obj.full_clean()
            obj.save()
            if not created:
                self.log('info', f'Cập nhật {obj}: {", ".join(diff)}', obj)
        if not created:
            obj.tags.add(self.tag_import)
        # phần cứng thật (thay device type tạm) + serial
        if is_dev and (f.model or f.serial):
            for c in netsync.apply_hardware(obj, f.vendor, f.model, f.serial, self.log):
                self.stats['hardware'] += 1
        # interface + MAC + IP + tài nguyên VM (dùng lại logic inventory của Scan)
        ifs = {n: dict(i) for n, i in f.interfaces.items()}
        mgmt_ips, oob = [], None
        for ip, typ, main in f.addresses():
            if typ == IF_IPMI:
                oob = oob or ip
            else:
                mgmt_ips.append(ip)
        itf_model = Interface if is_dev else VMInterface
        have = {i.name: i for i in itf_model.objects.filter(**({'device': obj} if is_dev else {'virtual_machine': obj}))}
        for ip in mgmt_ips:
            cidr = f'{ip}/{self.plen(ip)}'
            if IPAddress.objects.filter(address__net_host=ip).exclude(assigned_object_id=None).exists():
                continue                    # đã gắn (cho máy này: giữ; cho máy khác: inventory.apply sẽ cảnh báo)
            target = self._iface_for_ip(ifs, have, f, ip)
            ifs.setdefault(target, {'mac': '', 'ips': [], 'speed': None, 'physical': target != 'mgmt0',
                                    'enabled': True})['ips'].append(cidr)
        if oob and is_dev:
            ifs.setdefault('bmc', {'mac': '', 'ips': [], 'speed': None, 'physical': True, 'enabled': True})
            if not IPAddress.objects.filter(address__net_host=oob).exclude(assigned_object_id=None).exists():
                ifs['bmc']['ips'].append(f'{oob}/{self.plen(oob)}')
        res = f.resources()
        data = {'inventory': {'interfaces': ifs, 'hostname': f.name, 'serial': ''}, **res}
        job = SimpleNamespace(update_platform=False, update_resources=not is_dev and self.opts.details,
                              update_serial=False, update_interfaces=self.opts.details or bool(mgmt_ips),
                              update_ips=True)
        if not self.opts.details:
            data['inventory']['interfaces'] = {n: i for n, i in ifs.items() if i.get('ips')}
        changes = inventory.apply(obj, data, job, self.log)
        self.stats['interface_changes'] += len(changes)
        self._finish_interfaces(obj, f, is_dev)
        # Primary IPv4 / OOB IP
        obj.refresh_from_db()
        obj.snapshot()
        diff = []
        if not obj.primary_ip4_id:
            for ip in mgmt_ips:
                addr = IPAddress.objects.filter(address__net_host=ip).first()
                par = getattr(getattr(addr, 'assigned_object', None), 'parent_object', None)
                if addr and par == obj and addr.address.version == 4:
                    obj.primary_ip4 = addr
                    diff.append(f'primary IP {addr}')
                    break
        if is_dev and oob and not obj.oob_ip_id:
            addr = IPAddress.objects.filter(address__net_host=oob).first()
            if addr and getattr(getattr(addr, 'assigned_object', None), 'parent_object', None) == obj:
                obj.oob_ip = addr
                diff.append(f'OOB IP {addr}')
        if diff:
            obj.save()
            self.log('info', f'{obj}: {", ".join(diff)}', obj)
        for host_ip in mgmt_ips + ([oob] if oob else []):
            for t in IPAddress.objects.filter(address__net_host=host_ip):
                if t.description.startswith('Inventory') and not t.tags.filter(slug=TAG_IMPORT).exists():
                    t.tags.add(self.tag_import)

    def _iface_for_ip(self, ifs, have, f, ip):
        """IP của interface Zabbix nằm trên interface nào: đã có trong NetBox (mang IP / tên) > interface vật lý duy
        nhất thấy trong item > mgmt0."""
        phys = [n for n, i in ifs.items() if i.get('physical') and not i.get('lag')]
        if len(phys) == 1:
            return phys[0]
        busy = [n for n in phys if ifs[n].get('traffic')]
        if len(busy) == 1 and f.zh.get('interfaces') and any(i.get('type') == IF_AGENT for i in f.zh['interfaces']):
            return busy[0]                  # máy có agent: IP nằm trên cổng duy nhất đang có traffic
        if len(have) == 1:
            return next(iter(have))
        return 'mgmt0'

    def _finish_interfaces(self, obj, f, is_dev):
        """Điền alias (mô tả), loại LAG / ảo cho interface vừa tạo (inventory.apply chỉ biết physical / virtual)."""
        if not self.opts.details:
            return
        itf_model = Interface if is_dev else VMInterface
        for itf in itf_model.objects.filter(**({'device': obj} if is_dev else {'virtual_machine': obj}),
                                            name__in=list(f.interfaces)):
            info = f.interfaces[itf.name]
            changes = {}
            if info.get('alias') and not itf.description:
                changes['description'] = info['alias'][:200]
            if is_dev and info.get('lag') and itf.type != 'lag' and not itf.cable_id and \
                    not itf.member_interfaces.exists():
                changes['type'] = 'lag'
            if is_dev and itf.name == 'bmc' and not itf.mgmt_only:
                changes['mgmt_only'] = True
            if changes:
                itf.snapshot()
                for k, v in changes.items():
                    setattr(itf, k, v)
                itf.full_clean()
                itf.save()
        if is_dev:
            itf = Interface.objects.filter(device=obj, name='bmc', mgmt_only=False).first()
            if itf:
                itf.snapshot()
                itf.mgmt_only = True
                itf.save()

    # ---- sau khi có đủ máy
    def link_neighbors(self):
        st = Counter()
        n = 0
        for obj, f in self.objects:
            if f.neighbors and isinstance(obj, Device):
                n += len(f.neighbors)
                for nb in f.neighbors:
                    try:
                        with transaction.atomic():
                            netsync.apply_neighbors(obj, [nb], self.log, st)
                    except Exception as exc:
                        st['cable_failed'] += 1
                        self.log('warning', f"[CABLE] {obj} {nb['local']} ↔ {nb['name']} {nb['port']}: {exc}", obj)
        self.stats.update({f'lldp_{k}': v for k, v in st.items()})
        return n

    def snmp_credentials(self):
        """SNMP của host Zabbix (giá trị chữ hoặc macro dạng Text) -> SNMP credential của NetBox (bỏ trùng).
        Macro Secret / Vault không đọc được qua API -> báo."""
        from .models import SnmpCredential
        made = 0
        secret_missing = set()
        existing = [c.as_spec() for c in SnmpCredential.objects.all()]

        def resolve(value, f):
            value = str(value or '')
            if not value.startswith('{$'):
                return value
            host_m = {m['macro']: m.get('value', '') for m in f.zh.get('macros') or [] if str(m.get('type', '0')) == '0'}
            for t in f.zh.get('parentTemplates') or []:
                if value in self.data.macros['template'].get(t['templateid'], {}):
                    host_m.setdefault(value, self.data.macros['template'][t['templateid']][value])
            v = host_m.get(value, self.data.macros['global'].get(value))
            if v is None:
                secret_missing.add(value)
            return v or ''

        for obj, f in self.objects:
            for i in f.zh.get('interfaces') or []:
                if i.get('type') != IF_SNMP or not isinstance(i.get('details'), dict):
                    continue
                d = i['details']
                port = int(i.get('port') or 161) if str(i.get('port') or '161').isdigit() else 161
                if str(d.get('version')) in ('1', '2'):
                    comm = resolve(d.get('community'), f)
                    if not comm:
                        continue
                    spec = {'version': '2c', 'community': comm, 'port': port}
                    if any(e['version'] == '2c' and e['community'] == comm and e['port'] == port for e in existing):
                        continue
                    cred = SnmpCredential(name=f'Zabbix v2c #{len(existing) + 1}', version='2c', community=comm,
                                          port=port, description=f'Copied from Zabbix (host {f.zh["host"]})'[:200])
                elif str(d.get('version')) == '3':
                    user = resolve(d.get('securityname'), f)
                    level = V3_LEVEL.get(str(d.get('securitylevel')), 'noAuthNoPriv')
                    auth, priv = resolve(d.get('authpassphrase'), f), resolve(d.get('privpassphrase'), f)
                    if not user or (level != 'noAuthNoPriv' and len(auth) < 8) or (level == 'authPriv' and len(priv) < 8):
                        continue
                    spec = {'version': '3', 'user': user, 'port': port}
                    if any(e['version'] == '3' and e['user'] == user and e['port'] == port for e in existing):
                        continue
                    cred = SnmpCredential(
                        name=f'Zabbix v3 {user} #{len(existing) + 1}'[:100], version='3', security_name=user,
                        security_level=level, auth_protocol=V3_AUTH.get(str(d.get('authprotocol')), 'SHA'),
                        auth_password=auth, priv_protocol=V3_PRIV.get(str(d.get('privprotocol')), 'AES'),
                        priv_password=priv, port=port, description=f'Copied from Zabbix (host {f.zh["host"]})'[:200])
                else:
                    continue
                cred.full_clean()
                cred.save()
                existing.append({**cred.as_spec(), **spec})
                made += 1
                self.log('success', f'Tạo SNMP credential "{cred.name}" (SNMP {cred.get_version_display()}, '
                                    f'chép từ host {f.zh["host"]})', cred)
        if secret_missing:
            self.log('warning', 'Macro SNMP dạng Secret / Vault không đọc được qua API, nhập tay ở Monitor → '
                                f'Settings → Credentials → SNMP: {", ".join(sorted(secret_missing))}')
        self.stats['snmp_credentials'] = made
        return made

    def build_maps(self):
        from .netmap_apply import build_from_netbox
        out = []
        for site in Site.objects.filter(pk__in=[s for s in self.touched_sites if s]):
            netmap, created = build_from_netbox(site, self.user, 'Built after Zabbix import')
            out.append((netmap, created))
            self.log('success' if created else 'info',
                     f'Network map "{netmap}" ' + ('đã tạo' if created else 'đã có (bản đồ tự vẽ theo dữ liệu mới)'),
                     netmap)
        return out


def run(api, opts, log, user=None):
    """Toàn bộ một lần import. Trả (Importer, data)."""
    data = fetch(api, opts, log)
    log('info', f'Zabbix {data.version}: {len(data.hosts)} host khớp bộ lọc · '
                f'{sum(len(v) for v in data.items.values())} item đọc được')
    imp = Importer(data, opts, log, user)
    for zh in data.hosts:
        f = HostFacts(zh, data.items.get(zh['hostid'], []))
        try:
            with transaction.atomic():
                imp.host(f)
        except Exception as exc:
            imp.sites.clear()                    # site vừa tạo trong host lỗi đã bị rollback
            imp.stats['failed'] += 1
            log('failure', f'[ERROR] {f.name}: {exc}')
    if opts.snmp_credentials:
        imp.snmp_credentials()
    imp.link_neighbors()
    if opts.build_maps:
        imp.build_maps()
    return imp, data
