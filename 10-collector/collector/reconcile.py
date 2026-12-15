"""Đối chiếu dữ liệu thu thập với NetBox và ghi thay đổi.

Thứ tự ghi: Manufacturer/Type -> Device -> (Inventory item) -> Interface -> VLAN -> IP/MAC -> Cluster -> VM
            -> VM Interface/IP -> Virtual Disk.
Khoá nhận diện: server / chassis = serial (Dell: Service Tag); VM = UUID (lưu ở trường serial của VM);
                host hypervisor khớp sang Device theo serial (vCenter) hoặc tên (Proxmox).
Quyền sở hữu trường: tool CHỈ sửa trường kỹ thuật (TECH_FIELDS). Site, Location, Rack, Tenant, Role, mô tả,
                ghi chú, tên Device thuộc quyền con người (chỉ đặt giá trị ban đầu khi tạo mới).
Chính sách: mỗi thay đổi có "kind" -> policy auto | review | off (config). review = vào hàng chờ duyệt
                (`collector approve`). Không bao giờ xoá: thứ biến mất chỉ bị gắn tag stale sau N lần.
"""
import ipaddress
import logging
import re
import uuid as uuidlib
from datetime import datetime, timezone

from .netbox import NetBoxError

log = logging.getLogger('collector.reconcile')

TAG_SYNC, TAG_REVIEW, TAG_STALE = 'auto-sync', 'needs-review', 'stale'
CLUSTER_TYPES = {'vmware': 'vmware-vsphere', 'proxmox': 'proxmox-ve'}
TECH_FIELDS = {
    'dcim.device': ['serial', 'oob_ip', 'cluster', 'custom_fields.last_seen', 'custom_fields.sync_source', 'tags'],
    'virtualization.virtualmachine': ['name', 'serial', 'vcpus', 'memory', 'status', 'cluster', 'device',
                                      'primary_ip4', 'custom_fields.last_seen', 'custom_fields.sync_source', 'tags'],
    'dcim.interface': ['primary_mac_address', 'custom_fields.uplink_switch', 'custom_fields.uplink_port'],
    'virtualization.vminterface': ['primary_mac_address', 'mode', 'untagged_vlan'],
}
MFR_ALIASES = {'dell inc.': 'Dell', 'dell': 'Dell', 'hpe': 'HPE', 'hp': 'HPE', 'hewlett packard enterprise': 'HPE',
               'hewlett-packard': 'HPE', 'lenovo': 'Lenovo', 'ibm': 'Lenovo', 'vmware, inc.': 'VMware',
               'supermicro': 'Supermicro'}
PLANNED = {'id': None, 'planned': True}


def slugify(text):
    return re.sub(r'[^a-z0-9]+', '-', (text or '').lower()).strip('-')[:100] or 'x'


def _id(v):
    return v.get('id') if isinstance(v, dict) else v


def _tag_slugs(obj):
    return [t['slug'] for t in obj.get('tags') or []]


class Reconciler:
    def __init__(self, nb, cfg, *, dry_run=True, run_id='', state=None, force=None, reject=None):
        self.nb, self.cfg, self.dry = nb, cfg, dry_run
        self.run_id = run_id or uuidlib.uuid4().hex[:8]
        self.now = datetime.now(timezone.utc).isoformat(timespec='seconds')
        self.state = state if state is not None else {}
        self.force = set(force or ())         # (kind, key) được duyệt -> coi như auto
        self.reject = set(reject or ())       # (kind, key) bị từ chối -> bỏ qua lặng lẽ
        self.changes = []
        self.touched = 0                      # chỉ cập nhật last_seen
        self.seen = {}                        # source -> {'dcim.device': set(id), 'virtualization...': set}
        self._memo = {}
        self.host_devices = {}                # (source, tên host lower) -> device
        self.cluster_objs = {}                # (type, tên lower) -> cluster
        self.vlan_ids = {}                    # (source, vid) -> vlan id

    # ================================================================ chính sách & nhật ký thay đổi
    def propose(self, kind, action, obj, key, summary, fn, payload=None):
        pol = self.cfg['policy'].get(kind, 'review')
        ch = {'id': f'{self.run_id}-{len(self.changes) + 1:04d}', 'kind': kind, 'action': action, 'object': obj,
              'key': str(key),'summary': summary, 'status': None, 'payload': payload}
        self.changes.append(ch)
        if (kind, str(key)) in self.reject:
            ch['status'] = 'rejected'
            return None
        if pol == 'off':
            ch['status'] = 'skipped'
            return None
        if pol == 'review' and (kind, str(key)) not in self.force:
            ch['status'] = 'pending'
            return None
        if self.dry:
            ch['status'] = 'planned'
            return dict(PLANNED)
        try:
            res = fn()
            ch['status'] = 'applied'
            return res if res is not None else {}
        except NetBoxError as exc:
            ch['status'], ch['error'] = 'failed', str(exc)[:500]
            log.error('[FAILED] %s %s: %s', kind, key, exc)
            return None

    def info(self, kind, obj, key, summary):
        self.changes.append({'id': f'{self.run_id}-{len(self.changes) + 1:04d}', 'kind': kind, 'action': 'note',
                             'object': obj, 'key': key, 'summary': summary, 'status': 'info', 'payload': None})

    def _mark_seen(self, source, model, pk):
        if pk:
            self.seen.setdefault(source, {}).setdefault(model, set()).add(pk)

    # ================================================================ tra cứu (có nhớ trong 1 lần chạy)
    def _one(self, endpoint, **params):
        k = (endpoint, tuple(sorted(params.items())))
        if k not in self._memo:
            self._memo[k] = self.nb.first(endpoint, **params)
        return self._memo[k]

    def _forget(self, endpoint):
        for k in [k for k in self._memo if k[0] == endpoint]:
            self._memo.pop(k)

    def site(self, slug):
        if not slug:
            raise NetBoxError('chưa cấu hình site (defaults.site hoặc site của nguồn) để tạo thiết bị mới')
        s = self._one('dcim/sites/', slug=slug)
        if not s:
            raise NetBoxError(f'site "{slug}" chưa có trong NetBox (nhập tay dữ liệu nền trước)')
        return s

    def role(self, slug):
        r = self._one('dcim/device-roles/', slug=slug)
        if not r:
            raise NetBoxError(f'device role "{slug}" chưa có trong NetBox (chạy bootstrap hoặc tạo tay)')
        return r

    def tags(self, current=(), add=(), remove=()):
        slugs = [s for s in current if s not in remove]
        slugs += [s for s in add if s not in slugs]
        return [{'slug': s} for s in slugs]

    def cf(self, obj, source):
        """custom field kỹ thuật: last_seen + sync_source (gộp các nguồn đã thấy)."""
        cur = (obj or {}).get('custom_fields') or {}
        srcs = [s for s in (cur.get('sync_source') or '').split(',') if s]
        if source not in srcs:
            srcs.append(source)
        return {'last_seen': self.now, 'sync_source': ','.join(sorted(srcs))[:255]}

    # ================================================================ manufacturer / device type
    def manufacturer(self, name):
        name = MFR_ALIASES.get((name or '').strip().lower(), (name or '').strip()) or 'Unknown'
        m = self._one('dcim/manufacturers/', slug=slugify(name)) or self._one('dcim/manufacturers/', name__ie=name)
        if m:
            return m
        res = self.propose('manufacturer_create', 'create', 'dcim.manufacturer', slugify(name),
                           f'Manufacturer mới: {name}',
                           lambda: self.nb.create('dcim/manufacturers/', {'name': name, 'slug': slugify(name)}))
        self._forget('dcim/manufacturers/')
        return res

    def device_type(self, mfr, model, part_number='', child=False, parent=False, create=False):
        if not mfr or mfr.get('id') is None:
            return None
        for params in ({'model__ie': model}, {'part_number__ie': part_number} if part_number else None,
                       {'slug': slugify(model)}):
            if params:
                dt = self._one('dcim/device-types/', manufacturer_id=mfr['id'], **params)
                if dt:
                    return dt
        if not create:
            return None
        # loại tối giản (chưa có trong devicetype-library đã nạp) -> gắn needs-review để người kiểm tra
        data = {'manufacturer': mfr['id'], 'model': model or 'Unknown', 'slug': slugify(f"{mfr['slug']}-{model}"),
                'u_height': 0 if child else 1, 'tags': self.tags(add=[TAG_SYNC, TAG_REVIEW]),
                'comments': 'Tạo tự động bởi inventory collector (không có trong devicetype-library). Cần rà soát.'}
        if part_number:
            data['part_number'] = part_number[:50]
        if child:
            data['subdevice_role'] = 'child'
        if parent:
            data['subdevice_role'] = 'parent'
        dt = self.nb.create('dcim/device-types/', data)
        self._forget('dcim/device-types/')
        return dt

    # ================================================================ thiết bị vật lý (server / blade)
    def device_by_serial(self, serial):
        return self._one('dcim/devices/', serial=serial) if serial else None

    def sync_server(self, srv):
        serial, src = srv.get('serial'), srv['source']
        if not serial:
            self.info('device_create', 'dcim.device', src, f'{src}: BMC không trả serial -> bỏ qua')
            return None
        mfr = self.manufacturer(srv.get('manufacturer'))
        dev = self.device_by_serial(serial)
        is_child = (srv.get('chassis_type') or '') in ('Blade', 'Sled')
        if not dev:
            adopt = self._adopt_candidate(srv.get('name'))
            what = f'nhận Device #{adopt["id"]} "{adopt["name"]}" (chưa có serial)' if adopt else 'tạo Device mới'
            dev = self.propose(
                'device_create', 'create', 'dcim.device', serial,
                f'{srv.get("manufacturer")} {srv.get("model")} serial {serial} ({src}): {what}',
                lambda: self._create_device(srv, mfr, adopt, child=is_child,
                                            role_slug=srv.get('role') or self.cfg['defaults']['server_role']),
                payload={'type': 'server', 'data': srv})
            if not dev or dev.get('id') is None:
                return None
        else:
            self._update_device(dev, src, model=srv.get('model'))
        self._mark_seen(src, 'dcim.device', dev['id'])
        self._bmc(dev, srv)
        self._nics(dev, srv.get('nics') or [])
        self._inventory(dev, srv)
        return dev

    def _adopt_candidate(self, name):
        """Device nhập tay trùng tên, chưa có serial -> nhận làm của mình thay vì tạo trùng."""
        if not name:
            return None
        short = name.split('.')[0]
        for n in {name, short}:
            d = self._one('dcim/devices/', name__ie=n)
            if d and not d.get('serial'):
                return d
        return None

    def _create_device(self, srv, mfr, adopt, *, child=False, parent=False, role_slug='server'):
        src = srv['source']
        if adopt:
            return self.nb.update('dcim/devices/', adopt['id'], {
                'serial': srv['serial'], 'tags': self.tags(_tag_slugs(adopt), add=[TAG_SYNC]),
                'custom_fields': self.cf(adopt, src)})
        if not mfr or mfr.get('id') is None:
            raise NetBoxError('manufacturer chưa được tạo')
        dt = self.device_type(mfr, srv.get('model') or 'Unknown', srv.get('part_number') or '', child=child,
                              parent=parent, create=True)
        site = self.site(srv.get('site') or self.cfg['defaults']['site'])
        name = srv.get('name') or f"{srv.get('model') or 'server'}-{srv['serial']}"
        if self._one('dcim/devices/', site_id=site['id'], name__ie=name):
            name = f"{name} ({srv['serial']})"
        data = {'name': name[:64], 'device_type': dt['id'], 'role': self.role(role_slug)['id'], 'site': site['id'],
                'serial': srv['serial'], 'status': 'active', 'tags': self.tags(add=[TAG_SYNC, TAG_REVIEW]),
                'custom_fields': self.cf(None, src)}
        tenant = srv.get('tenant') or self.cfg['defaults'].get('tenant')
        if tenant:
            t = self._one('tenancy/tenants/', slug=tenant)
            if t:
                data['tenant'] = t['id']
        dev = self.nb.create('dcim/devices/', data)
        self._forget('dcim/devices/')
        return dev

    def _update_device(self, dev, src, model=None, extra=None, kind='device_update', note=''):
        patch, why = {}, []
        tags = _tag_slugs(dev)
        if TAG_SYNC not in tags or TAG_STALE in tags:
            patch['tags'] = self.tags(tags, add=[TAG_SYNC], remove=[TAG_STALE])
            why.append('bỏ tag stale' if TAG_STALE in tags else 'gắn tag auto-sync')
        for k, v in (extra or {}).items():
            if _id(dev.get(k)) != v:
                patch[k] = v
                why.append(note or k)
        new_cf = self.cf(dev, src)
        if (dev.get('custom_fields') or {}).get('sync_source') != new_cf['sync_source']:
            why.append(f'sync_source={new_cf["sync_source"]}')
        patch['custom_fields'] = new_cf
        if model and dev.get('device_type') and model.lower() not in (
                dev['device_type'].get('model', '').lower(), dev['device_type'].get('display', '').lower()):
            self.info('device_update', 'dcim.device', dev.get('serial'),
                      f'Device #{dev["id"]} "{dev["name"]}": model thực tế "{model}" khác device type '
                      f'"{dev["device_type"].get("model")}" (không tự sửa — người kiểm tra)')
        if not why:                       # chỉ last_seen: ghi thẳng, không làm rối báo cáo
            if not self.dry:
                self.nb.update('dcim/devices/', dev['id'], patch)
            self.touched += 1
            return dev
        res = self.propose(kind, 'update', 'dcim.device', dev.get('serial') or dev['id'],
                           f'Device #{dev["id"]} "{dev["name"]}": ' + ', '.join(why),
                           lambda: self.nb.update('dcim/devices/', dev['id'], patch))
        return res if res and res.get('id') else dev

    # ---------------------------------------------------------------- BMC / NIC / inventory
    def _interfaces(self, dev):
        k = ('ifaces', dev['id'])
        if k not in self._memo:
            self._memo[k] = self.nb.list('dcim/interfaces/', device_id=dev['id'])
        return self._memo[k]

    def _interface(self, dev, name, mac=None, **create):
        for i in self._interfaces(dev):
            if i['name'].lower() == name.lower():
                return i
        if mac:
            for i in self._interfaces(dev):
                if ((i.get('primary_mac_address') or {}).get('mac_address') or '').upper() == mac:
                    return i
        res = self.propose('interface', 'create', 'dcim.interface', f'{dev["id"]}:{name}',
                           f'Device "{dev["name"]}": interface mới {name}' + (f' ({mac})' if mac else ''),
                           lambda: self.nb.create('dcim/interfaces/', {
                               'device': dev['id'], 'name': name[:64], 'type': create.get('type', 'other'),
                               'mgmt_only': create.get('mgmt_only', False), 'tags': self.tags(add=[TAG_SYNC])}))
        if res and res.get('id'):
            self._interfaces(dev).append(res)
        return res

    def _mac(self, iface, mac, obj_type, endpoint):
        if not mac or not iface or iface.get('id') is None:
            return
        cur = ((iface.get('primary_mac_address') or {}).get('mac_address') or '').upper()
        if cur == mac:
            return

        def do():
            m = self.nb.first('dcim/mac-addresses/', mac_address=mac, assigned_object_id=iface['id'])
            if not m:
                m = self.nb.create('dcim/mac-addresses/', {'mac_address': mac, 'assigned_object_type': obj_type,
                                                          'assigned_object_id': iface['id']})
            return self.nb.update(endpoint, iface['id'], {'primary_mac_address': m['id']})
        self.propose('interface', 'update', obj_type, f'{iface["id"]}:mac',
                     f'{iface.get("name")}: MAC {cur or "—"} → {mac}', do)

    def _bmc(self, dev, srv):
        ip = srv.get('bmc_ip')
        if not ip:
            return
        iface = self._interface(dev, srv.get('bmc_interface') or 'BMC', type='1000base-t', mgmt_only=True)
        if not iface or iface.get('id') is None:
            return
        ipobj = self._ip(ip, 'dcim.interface', iface, f'BMC {srv.get("bmc_address")}')
        if ipobj and ipobj.get('id') and _id(dev.get('oob_ip')) != ipobj['id']:
            self.propose('device_update', 'update', 'dcim.device', f'{dev["id"]}:oob_ip',
                         f'Device "{dev["name"]}": OOB IP = {ip}',
                         lambda: self.nb.update('dcim/devices/', dev['id'], {'oob_ip': ipobj['id']}))

    def _ip(self, cidr, obj_type, iface, label):
        try:
            ipaddress.ip_interface(cidr)
        except ValueError:
            return None
        host = cidr.split('/')[0]
        found = [i for i in self.nb.list('ipam/ip-addresses/', address=host) if i['address'].split('/')[0] == host]
        same = [i for i in found if i.get('assigned_object_type') == obj_type and i.get('assigned_object_id') == iface['id']]
        if same:
            return same[0]
        free = [i for i in found if not i.get('assigned_object_id')]
        if free:
            return self.propose('ip', 'update', 'ipam.ipaddress', host, f'{label}: gán IP có sẵn {free[0]["address"]}',
                                lambda: self.nb.update('ipam/ip-addresses/', free[0]['id'], {
                                    'assigned_object_type': obj_type, 'assigned_object_id': iface['id']}))
        if found:
            self.info('ip', 'ipam.ipaddress', host, f'{label}: IP {host} đang gán cho đối tượng khác '
                                                    f'(#{found[0]["id"]}) -> không tự chuyển, cần kiểm tra')
            return None
        return self.propose('ip', 'create', 'ipam.ipaddress', host, f'{label}: IP mới {cidr}',
                            lambda: self.nb.create('ipam/ip-addresses/', {
                                'address': cidr, 'status': 'active', 'assigned_object_type': obj_type,
                                'assigned_object_id': iface['id'], 'tags': self.tags(add=[TAG_SYNC])}))

    def _nics(self, dev, nics):
        for n in nics:
            iface = self._interface(dev, n['name'], n.get('mac'))
            if not iface or iface.get('id') is None:
                continue
            self._mac(iface, n.get('mac'), 'dcim.interface', 'dcim/interfaces/')
            lldp = n.get('lldp') or {}
            if lldp:
                cur = iface.get('custom_fields') or {}
                want = {'uplink_switch': str(lldp.get('switch') or '')[:100], 'uplink_port': str(lldp.get('port') or '')[:100]}
                if any(cur.get(k) != v for k, v in want.items()):
                    self.propose('interface', 'update', 'dcim.interface', f'{iface["id"]}:uplink',
                                 f'{dev["name"]}/{iface["name"]}: uplink {want["uplink_switch"]} {want["uplink_port"]}',
                                 lambda i=iface, w=want: self.nb.update('dcim/interfaces/', i['id'], {'custom_fields': w}))
                self._cable(dev, iface, lldp)

    def _cable(self, dev, iface, lldp):
        """Chỉ đề xuất cable khi switch + cổng đã có trong NetBox và cả 2 đầu đang trống (mặc định tắt)."""
        if self.cfg['policy'].get('cable') == 'off' or iface.get('cable'):
            return
        sw = self._one('dcim/devices/', name__ie=lldp.get('switch')) if lldp.get('switch') else None
        if not sw:
            return
        port = self._one('dcim/interfaces/', device_id=sw['id'], name__ie=lldp.get('port') or '')
        if not port or port.get('cable'):
            return
        key = f'{iface["id"]}-{port["id"]}'
        self.propose('cable', 'create', 'dcim.cable', key,
                     f'Cable {dev["name"]}/{iface["name"]} ↔ {sw["name"]}/{port["name"]} (theo LLDP)',
                     lambda: self.nb.create('dcim/cables/', {
                         'a_terminations': [{'object_type': 'dcim.interface', 'object_id': iface['id']}],
                         'b_terminations': [{'object_type': 'dcim.interface', 'object_id': port['id']}],
                         'status': 'connected', 'tags': self.tags(add=[TAG_SYNC])}),
                     payload={'type': 'cable', 'data': {'a': iface['id'], 'b': port['id'], 'label': key}})

    def _inventory(self, dev, srv):
        items = []
        for c in srv.get('cpus') or []:
            items.append((f"CPU {c['name']}", c.get('model'), c.get('serial'),
                          f"{c.get('cores')} cores" if c.get('cores') else ''))
        if srv.get('memory_gib'):
            items.append(('Memory', '', '', f"{srv['memory_gib']} GiB total"))
        for d in srv.get('disks') or []:
            items.append((f"Disk {d['name']}", d.get('model'), d.get('serial'),
                          ' '.join(x for x in (f"{d['size_gb']} GB" if d.get('size_gb') else '', d.get('media') or '') if x)))
        for p in srv.get('psus') or []:
            items.append((f"PSU {p['name']}", p.get('model'), p.get('serial'), f"{p['watts']} W" if p.get('watts') else ''))
        if not items:
            return
        existing = {i['name'].lower(): i for i in self.nb.list('dcim/inventory-items/', device_id=dev['id'])}
        for name, part, serial, desc in items:
            name = name[:64]
            want = {'part_id': (part or '')[:50], 'serial': (serial or '')[:50], 'description': (desc or '')[:200]}
            cur = existing.get(name.lower())
            if cur is None:
                self.propose('inventory', 'create', 'dcim.inventoryitem', f'{dev["id"]}:{name}',
                             f'{dev["name"]}: ' + ' '.join(x for x in (name, want['part_id'], want['description']) if x),
                             lambda n=name, w=want: self.nb.create('dcim/inventory-items/', {
                                 'device': dev['id'], 'name': n, **w, 'tags': self.tags(add=[TAG_SYNC])}))
            elif any((cur.get(k) or '') != v for k, v in want.items()):
                self.propose('inventory', 'update', 'dcim.inventoryitem', f'{dev["id"]}:{name}',
                             f'{dev["name"]}: {name} cập nhật ' + ', '.join(
                                 f'{k}: {cur.get(k) or "—"} → {v or "—"}' for k, v in want.items() if (cur.get(k) or '') != v),
                             lambda c=cur, w=want: self.nb.update('dcim/inventory-items/', c['id'], w))

    # ================================================================ chassis blade
    def sync_chassis(self, ch):
        serial, src = ch.get('serial'), ch['source']
        if not serial:
            self.info('device_create', 'dcim.device', src, f'{src}: chassis "{ch.get("name")}" không có serial')
            return
        mfr = self.manufacturer(ch.get('manufacturer'))
        dev = self.device_by_serial(serial)
        if not dev:
            dev = self.propose(
                'device_create', 'create', 'dcim.device', serial,
                f'Chassis {ch.get("manufacturer")} {ch.get("model")} serial {serial} ({src}): tạo Device mới',
                lambda: self._create_device({**ch, 'name': ch.get('name')}, mfr, self._adopt_candidate(ch.get('name')),
                                            parent=True, role_slug=ch.get('role') or self.cfg['defaults']['chassis_role']),
                payload={'type': 'chassis', 'data': ch})
            if not dev or dev.get('id') is None:
                return
        else:
            self._update_device(dev, src, model=ch.get('model'))
        self._mark_seen(src, 'dcim.device', dev['id'])
        bays = self.nb.list('dcim/device-bays/', device_id=dev['id'])
        for b in ch.get('bays') or []:
            blade = self.device_by_serial(b['serial'])
            if not blade:
                self.info('bay_assign', 'dcim.devicebay', f'{serial}:{b["slot"]}',
                          f'Chassis "{dev["name"]}" khe {b["slot"]}: blade serial {b["serial"]} chưa có trong NetBox '
                          '(thêm BMC của blade vào danh sách seed Redfish)')
                continue
            digits = re.sub(r'\D', '', b['slot'])
            bay = next((x for x in bays if re.sub(r'\D', '', x['name']) == digits), None)
            installed = _id((bay or {}).get('installed_device'))
            if bay and installed == blade['id']:
                continue
            if bay and installed:
                self.info('bay_assign', 'dcim.devicebay', f'{serial}:{b["slot"]}',
                          f'Chassis "{dev["name"]}" khe {b["slot"]}: NetBox ghi Device #{installed}, thực tế là '
                          f'"{blade["name"]}" (serial {b["serial"]}) -> cần kiểm tra')
                continue

            def assign(bay=bay, blade=blade, slot=b['slot']):
                target = bay or self.nb.create('dcim/device-bays/', {'device': dev['id'], 'name': f'Slot {slot}'})
                return self.nb.update('dcim/device-bays/', target['id'], {'installed_device': blade['id']})
            self.propose('bay_assign', 'update', 'dcim.devicebay', f'{serial}:{b["slot"]}',
                         f'Chassis "{dev["name"]}" khe {b["slot"]} ← blade "{blade["name"]}" ({b["serial"]})', assign,
                         payload={'type': 'chassis', 'data': ch})

    # ================================================================ cluster / host / VLAN
    def sync_cluster(self, c):
        tslug = CLUSTER_TYPES.get(c['type'], c['type'])
        ctype = self._one('virtualization/cluster-types/', slug=tslug)
        if not ctype:
            raise NetBoxError(f'cluster type "{tslug}" chưa có (chạy bootstrap)')
        cl = self._one('virtualization/clusters/', name__ie=c['name'], type_id=ctype['id'])
        if not cl:
            def create():
                data = {'name': c['name'], 'type': ctype['id'], 'status': 'active',
                        'tags': self.tags(add=[TAG_SYNC, TAG_REVIEW]), 'custom_fields': {'sync_source': c['source']}}
                site_slug = c.get('site') or self.cfg['defaults']['site']
                if site_slug:
                    data.update(scope_type='dcim.site', scope_id=self.site(site_slug)['id'])
                return self.nb.create('virtualization/clusters/', data)
            cl = self.propose('cluster_create', 'create', 'virtualization.cluster', f'{tslug}:{c["name"]}',
                              f'Cluster {tslug} "{c["name"]}" ({c["source"]}): tạo mới', create,
                              payload={'type': 'cluster', 'data': c})
        if cl and cl.get('id') is not None:
            self.cluster_objs[(c['type'], c['name'].lower())] = cl
        return cl

    def sync_host(self, h, ctype):
        """Host hypervisor -> Device có sẵn (theo serial, rồi theo tên). Không tự tạo Device từ hypervisor."""
        if re.match(r'^(VMware-|QEMU|None$|To be filled|Default string|0+$)', h.get('serial') or '', re.I):
            h = {**h, 'serial': None}          # ESXi lồng / phần cứng ảo: serial không duy nhất -> chỉ khớp theo tên
        dev = self.device_by_serial(h.get('serial')) if h.get('serial') else None
        by_name = False
        if not dev:
            short = h['name'].split('.')[0]
            for params in ({'name__ie': h['name']}, {'name__ie': short}, {'name__isw': f'{short}.'}):
                dev = self._one('dcim/devices/', **params)     # 'pve1' khớp cả Device 'pve1.corp.local'
                if dev:
                    by_name = True
                    break
        if not dev:
            self.info('device_create', 'dcim.device', h.get('serial') or h['name'],
                      f'Host {h["name"]} (serial {h.get("serial") or "?"}, {h["source"]}) chưa có trong NetBox: '
                      'thêm BMC của máy vào seed Redfish hoặc tạo Device tay')
            return None
        cl = self.cluster_objs.get((ctype, h['cluster'].lower()))
        extra = {}
        if cl and cl.get('id'):
            extra['cluster'] = cl['id']
        if by_name and h.get('serial') and not dev.get('serial'):
            extra['serial'] = h['serial']
        dev = self._update_device(dev, h['source'], extra=extra, note='cluster/serial theo hypervisor')
        self._mark_seen(h['source'], 'dcim.device', dev['id'])
        self.host_devices[(h['source'], h['name'].lower())] = dev
        return dev

    def vlan(self, source, vid, name):
        if not vid:
            return None
        k = (source, vid)
        if k in self.vlan_ids:
            return self.vlan_ids[k]
        gslug = slugify(f'sync-{source}')[:100]
        group = self._one('ipam/vlan-groups/', slug=gslug)
        if not group:
            group = self.propose('vlan', 'create', 'ipam.vlangroup', gslug, f'VLAN group "{source}"',
                                 lambda: self.nb.create('ipam/vlan-groups/', {
                                     'name': f'{source}'[:100], 'slug': gslug, 'tags': self.tags(add=[TAG_SYNC]),
                                     'description': 'Tạo tự động từ port group / bridge của hypervisor'}))
            self._forget('ipam/vlan-groups/')
            if not group or group.get('id') is None:
                return None
        v = self._one('ipam/vlans/', group_id=group['id'], vid=vid)
        if not v:
            v = self.propose('vlan', 'create', 'ipam.vlan', f'{gslug}:{vid}', f'VLAN {vid} "{name}" ({source})',
                             lambda: self.nb.create('ipam/vlans/', {'vid': vid, 'name': (name or f'VLAN {vid}')[:64],
                                                                    'group': group['id'], 'status': 'active',
                                                                    'tags': self.tags(add=[TAG_SYNC])}))
        vid_id = v.get('id') if v else None
        self.vlan_ids[k] = vid_id
        return vid_id

    # ================================================================ VM
    def sync_vm(self, vm, ctype):
        src = vm['source']
        cl = self.cluster_objs.get((ctype, (vm.get('cluster') or '').lower()))
        if not cl:
            self.info('vm_create', 'virtualization.virtualmachine', vm['uuid'],
                      f'VM "{vm["name"]}": cluster "{vm.get("cluster")}" chưa có / đang chờ duyệt -> để lần sau')
            return None
        cur = self._one('virtualization/virtual-machines/', serial=vm['uuid'])
        if not cur and vm.get('bios_uuid'):
            cur = self._one('virtualization/virtual-machines/', serial=vm['bios_uuid'])
        host = self.host_devices.get((src, (vm.get('host') or '').lower()))
        host_id = host['id'] if host and _id(host.get('cluster')) == cl['id'] else None
        want = {'name': (vm['name'] or '')[:64], 'vcpus': vm.get('vcpus'), 'memory': vm.get('memory_mb'),
                'status': vm['status'], 'cluster': cl['id'], 'device': host_id, 'serial': vm['uuid']}
        if not cur:
            adopt = self._one('virtualization/virtual-machines/', cluster_id=cl['id'], name__ie=want['name'])
            if adopt and not adopt.get('serial'):
                cur = adopt
                self.info('vm_update', 'virtualization.virtualmachine', vm['uuid'],
                          f'VM "{want["name"]}": nhận VM #{adopt["id"]} nhập tay (chưa có UUID)')
        if not cur:
            def create():
                data = {k: v for k, v in want.items() if v is not None}
                if self._one('virtualization/virtual-machines/', cluster_id=cl['id'], name__ie=data['name']):
                    data['name'] = f"{data['name'][:50]} ({vm['uuid'][:8]})"
                data.update(tags=self.tags(add=[TAG_SYNC, TAG_REVIEW]), custom_fields=self.cf(None, src))
                if self.cfg['defaults'].get('vm_role'):
                    data['role'] = self.role(self.cfg['defaults']['vm_role'])['id']
                return self.nb.create('virtualization/virtual-machines/', data)
            cur = self.propose('vm_create', 'create', 'virtualization.virtualmachine', vm['uuid'],
                               f'VM mới "{want["name"]}" ({src}, cluster {vm.get("cluster")}, host {vm.get("host")}, '
                               f'{want["vcpus"]} vCPU, {want["memory"]} MB)', create, payload={'type': 'vm', 'data': vm})
            if not cur or cur.get('id') is None:
                return None
        else:
            cur = self._update_vm(cur, want, vm, src)
        self._mark_seen(src, 'virtualization.virtualmachine', cur['id'])
        self._vm_nics(cur, vm, src)
        self._vm_disks(cur, vm)
        return cur

    def _update_vm(self, cur, want, vm, src):
        patch, why = {}, []
        cluster_moved = _id(cur.get('cluster')) != want['cluster']
        for k, v in want.items():
            have = _id(cur.get(k))
            if k == 'status':
                have = (cur.get('status') or {}).get('value')
            if k == 'vcpus' and have is not None:
                have = float(have)
                v = float(v) if v is not None else None
            # host chưa có trong NetBox -> giữ nguyên host đang ghi, trừ khi VM đổi cluster (host cũ không còn hợp lệ)
            if (v is not None and have != v) or (k == 'device' and v is None and have and cluster_moved):
                patch[k] = v
                if k == 'device':
                    old = (cur.get('device') or {}).get('name') or '—'
                    why.append(f'host {old} → {vm.get("host") if v else "—"}' + (' (vMotion)' if v and have else ''))
                elif k != 'serial':
                    why.append(f'{k}: {cur.get(k) if not isinstance(cur.get(k), dict) else cur[k].get("name") or cur[k].get("value")} → {v}')
                else:
                    why.append('gắn UUID')
        tags = _tag_slugs(cur)
        if TAG_SYNC not in tags or TAG_STALE in tags:
            patch['tags'] = self.tags(tags, add=[TAG_SYNC], remove=[TAG_STALE])
            why.append('bỏ tag stale' if TAG_STALE in tags else 'gắn tag auto-sync')
        patch['custom_fields'] = self.cf(cur, src)
        if not why:
            if not self.dry:
                self.nb.update('virtualization/virtual-machines/', cur['id'], patch)
            self.touched += 1
            return cur
        res = self.propose('vm_update', 'update', 'virtualization.virtualmachine', vm['uuid'],
                           f'VM #{cur["id"]} "{cur["name"]}": ' + '; '.join(why),
                           lambda: self.nb.update('virtualization/virtual-machines/', cur['id'], patch))
        return res if res and res.get('id') else cur

    def _vm_nics(self, cur, vm, src):
        existing = self.nb.list('virtualization/interfaces/', virtual_machine_id=cur['id'])
        first_ip = None
        for n in vm.get('nics') or []:
            iface = next((i for i in existing if i['name'].lower() == n['name'].lower()), None) or next(
                (i for i in existing if n.get('mac') and
                 ((i.get('primary_mac_address') or {}).get('mac_address') or '').upper() == n['mac']), None)
            if not iface:
                iface = self.propose('interface', 'create', 'virtualization.vminterface', f'{cur["id"]}:{n["name"]}',
                                     f'VM "{cur["name"]}": interface {n["name"]} {n.get("mac") or ""}',
                                     lambda n=n: self.nb.create('virtualization/interfaces/', {
                                         'virtual_machine': cur['id'], 'name': n['name'][:64],
                                         'tags': self.tags(add=[TAG_SYNC])}))
                if not iface or iface.get('id') is None:
                    continue
            self._mac(iface, n.get('mac'), 'virtualization.vminterface', 'virtualization/interfaces/')
            vlan_id = self.vlan(src, n.get('vlan'), n.get('network'))
            if vlan_id and _id(iface.get('untagged_vlan')) != vlan_id:
                self.propose('interface', 'update', 'virtualization.vminterface', f'{iface["id"]}:vlan',
                             f'VM "{cur["name"]}" / {iface["name"]}: VLAN {n.get("vlan")} ({n.get("network")})',
                             lambda i=iface, v=vlan_id: self.nb.update('virtualization/interfaces/', i['id'], {
                                 'mode': 'access', 'untagged_vlan': v}))
            for cidr in n.get('ips') or []:
                ip = self._ip(cidr, 'virtualization.vminterface', iface, f'VM "{cur["name"]}"')
                if ip and ip.get('id') and not first_ip and ':' not in cidr:
                    first_ip = ip
        if first_ip and not cur.get('primary_ip4'):
            self.propose('vm_update', 'update', 'virtualization.virtualmachine', f'{vm["uuid"]}:ip',
                         f'VM "{cur["name"]}": primary IPv4 = {first_ip["address"]}',
                         lambda: self.nb.update('virtualization/virtual-machines/', cur['id'],
                                                {'primary_ip4': first_ip['id']}))

    def _vm_disks(self, cur, vm):
        existing = {d['name'].lower(): d for d in self.nb.list('virtualization/virtual-disks/', virtual_machine_id=cur['id'])}
        for d in vm.get('disks') or []:
            have = existing.get(d['name'].lower())
            if not have:
                self.propose('vm_disk', 'create', 'virtualization.virtualdisk', f'{cur["id"]}:{d["name"]}',
                             f'VM "{cur["name"]}": disk {d["name"]} {d["size_mb"]} MB',
                             lambda d=d: self.nb.create('virtualization/virtual-disks/', {
                                 'virtual_machine': cur['id'], 'name': d['name'][:64], 'size': d['size_mb'],
                                 'tags': self.tags(add=[TAG_SYNC])}))
            elif have.get('size') != d['size_mb']:
                self.propose('vm_disk', 'update', 'virtualization.virtualdisk', f'{cur["id"]}:{d["name"]}',
                             f'VM "{cur["name"]}": disk {d["name"]} {have.get("size")} → {d["size_mb"]} MB',
                             lambda h=have, d=d: self.nb.update('virtualization/virtual-disks/', h['id'],
                                                                {'size': d['size_mb']}))

    # ================================================================ biến mất -> stale (không xoá)
    def mark_missing(self, source, stale_after):
        misses = self.state.setdefault('misses', {})
        for endpoint, model in (('dcim/devices/', 'dcim.device'),
                                ('virtualization/virtual-machines/', 'virtualization.virtualmachine')):
            seen = self.seen.get(source, {}).get(model, set())
            for obj in self.nb.list(endpoint, cf_sync_source__ic=source, tag=TAG_SYNC):
                srcs = ((obj.get('custom_fields') or {}).get('sync_source') or '').split(',')
                if source not in srcs:
                    continue
                k = f'{model}:{obj["id"]}:{source}'
                if obj['id'] in seen:
                    misses.pop(k, None)
                    continue
                misses[k] = misses.get(k, 0) + 1
                tags = _tag_slugs(obj)
                if misses[k] >= stale_after and TAG_STALE not in tags:
                    self.propose('stale', 'update', model, f'{obj["id"]}:stale',
                                 f'{obj["name"]}: không thấy trên {source} {misses[k]} lần liên tiếp -> gắn tag stale '
                                 '(không xoá, cần người kiểm tra)',
                                 lambda o=obj, t=tags, e=endpoint: self.nb.update(e, o['id'], {
                                     'tags': self.tags(t, add=[TAG_STALE])}))
                elif misses[k] < stale_after:
                    self.info('stale', model, f'{obj["id"]}', f'{obj["name"]}: không thấy trên {source} '
                                                               f'({misses[k]}/{stale_after})')

    # ================================================================ tổng kết
    def counts(self):
        out = {}
        for c in self.changes:
            out[c['status']] = out.get(c['status'], 0) + 1
        return out
