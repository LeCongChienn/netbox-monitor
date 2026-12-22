"""Scan: ghi phần cứng, IP / MAC (SNMP), cable (LLDP / CDP), cụm + VM (máy ảo hoá) vào NetBox.

Nguyên tắc như inventory.py (NetBox là nguồn sự thật):
  - Chỉ THÊM / ĐIỀN chỗ trống, không xoá gì; mọi thay đổi qua snapshot() + save() -> có changelog.
  - Device type chỉ đổi khi đang là loại tạm (tạo từ sơ đồ mạng / Scan / Generic).
  - Cable chỉ tạo khi CẢ HAI đầu interface đã có và đang trống; interface đã có cable khác -> chỉ cảnh báo.
    Ngoại lệ: cable do Network map tạo giữa 2 interface tạm (eth0, eth1... của sơ đồ) được chuyển sang đúng cổng thật.
  - VM thấy trên máy ảo hoá: tạo mới (tag discovered) / điền vCPU, RAM, host; VM không còn thấy thì chỉ ghi log.
  - Bảng MAC của switch: cổng chỉ thấy ĐÚNG 1 MAC (không phải cổng uplink LLDP/CDP) và MAC đó thuộc một interface trong
    NetBox -> Cable cổng switch ↔ interface của máy. Cổng nhiều MAC (uplink, AP, hub, điện thoại IP) -> chỉ báo.
  - Bảng ARP của router / switch L3: điền MAC cho interface mang IP đó (khi còn trống).
"""
import re
from collections import defaultdict
from types import SimpleNamespace

from django.contrib.contenttypes.models import ContentType
from django.utils.text import slugify

from dcim.models import Cable, Device, DeviceType, Interface, InventoryItem, MACAddress, Manufacturer
from extras.models import Tag
from ipam.models import IPAddress
from virtualization.models import Cluster, ClusterType, VirtualMachine

from . import inventory

PLACEHOLDER_TYPES = {'imported-network-map', 'generic-discovered'}
TAG_DISCOVERED = 'discovered'
# tên dài -> viết tắt để so cổng giữa 2 đầu LLDP (GigabitEthernet1/0/1 = Gi1/0/1)
ABBR = [('hundredgigabitethernet', 'hu'), ('hundredgige', 'hu'), ('fortygigabitethernet', 'fo'), ('fortygige', 'fo'),
        ('twentyfivegigabitethernet', 'twe'), ('twentyfivegige', 'twe'), ('tengigabitethernet', 'te'),
        ('tengige', 'te'), ('gigabitethernet', 'gi'), ('fastethernet', 'fa'), ('port-channel', 'po'),
        ('ethernet', 'eth'), ('management', 'mgmt')]
VIRT_TYPE = {'proxmox': ('Proxmox VE', 'proxmox-ve'), 'kvm': ('KVM / libvirt', 'kvm-libvirt'),
             'esxi': ('VMware ESXi', 'vmware-esxi')}


def _tag():
    return Tag.objects.filter(slug=TAG_DISCOVERED).first()


def norm_if(name):
    s = re.sub(r'\s+', '', (name or '').lower())
    for long, short in ABBR:
        if s.startswith(long):
            s = short + s[len(long):]
            break
    return re.sub(r'^(et|eth)(?=\d)', 'eth', s)


# ----------------------------------------------------------------------------------------------- phần cứng
# tên hãng do BIOS / SNMP báo -> tên Manufacturer chuẩn (tránh "Dell Inc." và "Dell" thành 2 hãng)
VENDOR_ALIAS = [(r'^dell\b', 'Dell'), (r'^(hewlett[- ]packard enterprise|hpe)\b', 'HPE'), (r'^(hewlett[- ]packard|hp)\b', 'HP'),
                (r'^lenovo\b', 'Lenovo'), (r'^asus', 'ASUS'), (r'^acer\b', 'Acer'), (r'^micro-star|^msi\b', 'MSI'),
                (r'^gigabyte', 'Gigabyte'), (r'^supermicro', 'Supermicro'), (r'^microsoft', 'Microsoft'),
                (r'^vmware', 'VMware'), (r'^apple', 'Apple'), (r'^intel\b', 'Intel'), (r'^fujitsu', 'Fujitsu'),
                (r'^toshiba|^dynabook', 'Toshiba'), (r'^samsung', 'Samsung'), (r'^cisco', 'Cisco')]


def norm_vendor(v):
    v = (v or '').strip()
    for rx, name in VENDOR_ALIAS:
        if re.match(rx, v, re.I):
            return name
    return re.sub(r'[,.]?\s+(inc|corp|corporation|co|ltd|limited|gmbh|llc)\.?$', '', v, flags=re.I).strip()


def apply_hardware(dev, vendor, model, serial, log):
    """Device: gán Device type thật thay loại tạm (tìm theo model / part number, chưa có thì tạo), điền serial."""
    changes = []
    vendor = norm_vendor(vendor)
    if not isinstance(dev, Device):
        return changes
    dev.refresh_from_db()
    model = (model or '').strip()[:100]
    vendor = (vendor or '').strip()[:100]
    placeholder = dev.device_type.slug in PLACEHOLDER_TYPES or dev.device_type.manufacturer.slug == 'generic'
    if model and placeholder:
        dtype = DeviceType.objects.filter(model__iexact=model).first() or \
            DeviceType.objects.filter(part_number__iexact=model).first()
        if dtype is None and vendor:
            mfr = Manufacturer.objects.filter(name__iexact=vendor).first()
            if mfr is None:
                mfr = Manufacturer(name=vendor, slug=slugify(vendor)[:100] or 'vendor')
                mfr.full_clean()
                mfr.save()
                changes.append(f'manufacturer {vendor}')
                log('success', f'Tạo manufacturer {vendor}', mfr)
            dtype = DeviceType(manufacturer=mfr, model=model, slug=slugify(f'{vendor}-{model}')[:100], u_height=1,
                               comments='Tạo tự động bởi Scan (SNMP / SSH) — bổ sung cổng, ảnh, chiều cao khi cần.')
            dtype.full_clean()
            dtype.save()
            changes.append(f'device type {vendor} {model}')
            log('success', f'Tạo device type {vendor} {model}', dtype)
        if dtype is not None and dtype.pk != dev.device_type_id:
            old = dev.device_type
            dev.snapshot()
            dev.device_type = dtype
            try:
                dev.full_clean()
                dev.save()
                changes.append(f'type {old.model} -> {dtype}')
                log('info', f'Device type: {old.model} -> {dtype}', dev)
            except Exception as exc:                 # vd. chiều cao không vừa vị trí trong rack
                dev.refresh_from_db()
                log('warning', f'Không đổi được device type sang {dtype}: {exc}', dev)
    elif model and not placeholder and model.lower() not in (dev.device_type.model.lower(), (dev.device_type.part_number or '').lower()):
        log('info', f'Model thực tế "{model}" khác device type {dev.device_type} (không ghi đè)', dev)
    if serial and not dev.serial:
        dev.refresh_from_db()
        dev.snapshot()
        dev.serial = serial[:50]
        dev.save()
        changes.append(f'serial={dev.serial}')
    return changes


# ----------------------------------------------------------------------------------------------- IP / MAC
def apply_snmp_addresses(obj, ifaces, addresses, log):
    """MAC (ifPhysAddress) + IP (ipAddrTable) cho các interface ĐÃ có trong NetBox, dùng chung logic của inventory."""
    is_dev = isinstance(obj, Device)
    existing = {i.name for i in (obj.interfaces.all() if is_dev else obj.interfaces.all())}
    inv = {}
    for it in ifaces:
        if it['name'] in existing and (it.get('mac') or addresses.get(it['name'])):
            inv[it['name']] = {'mac': it.get('mac', ''), 'ips': addresses.get(it['name'], [])}
    if not inv:
        return []
    job = SimpleNamespace(update_platform=False, update_resources=False, update_serial=False,
                          update_interfaces=True, update_ips=True)
    return inventory.apply(obj, {'inventory': {'interfaces': inv, 'hostname': str(obj)}}, job, log)


# ----------------------------------------------------------------------------------------------- cable
def _find_device(name, mgmt_ip=''):
    for cand in (name, (name or '').split('.')[0]):
        if cand:
            d = Device.objects.filter(name__iexact=cand).first()
            if d:
                return d
    if mgmt_ip:
        ip = IPAddress.objects.filter(address__net_host=mgmt_ip).first()
        host = getattr(getattr(ip, 'assigned_object', None), 'device', None)
        if isinstance(host, Device):
            return host
    return None


def _find_iface(dev, *names):
    itfs = list(dev.interfaces.all())
    for n in names:
        if not n:
            continue
        hit = next((i for i in itfs if i.name.lower() == n.lower()), None) or \
            next((i for i in itfs if norm_if(i.name) == norm_if(n)), None)
        if hit:
            return hit
    return None


def _placeholder_iface(itf):
    from .models import NetworkMapObject
    return bool(re.fullmatch(r'eth\d+', itf.name)) and itf.type == 'other' and NetworkMapObject.objects.filter(
        object_type=ContentType.objects.get_for_model(Interface), object_id=itf.pk).exists()


def apply_neighbors(dev, neighbors, log, stats):
    """Hàng xóm LLDP / CDP của dev -> Cable giữa 2 interface (chỉ Device)."""
    if not isinstance(dev, Device):
        return []
    changes = []
    tag = _tag()
    for nb in neighbors:
        local = _find_iface(dev, nb['local'])
        peer = _find_device(nb['name'], nb.get('mgmt_ip', ''))
        what = f"{dev.name} {nb['local']} ↔ {nb['name']} {nb['port']} ({nb['proto'].upper()})"
        if peer is None:
            stats['nb_unknown'] += 1
            log('info', f'[NEIGHBOR] {what}: thiết bị đầu kia chưa có trong NetBox', dev)
            continue
        if peer.pk == dev.pk:
            continue
        remote = _find_iface(peer, nb['port'], nb.get('port_descr'))
        if local is None or remote is None:
            stats['nb_noif'] += 1
            miss = ', '.join(x for x, i in ((f'{dev.name} {nb["local"]}', local), (f'{peer.name} {nb["port"]}', remote))
                             if i is None)
            log('warning', f'[NEIGHBOR] {what}: chưa có interface {miss} trong NetBox (quét thiết bị đó để tạo)', dev)
            continue
        if local.cable_id and local.cable_id == remote.cable_id:
            stats['cable_ok'] += 1
            continue
        if local.cable_id or remote.cable_id:
            busy = local if local.cable_id else remote
            stats['cable_conflict'] += 1
            log('warning', f'[CABLE] {what}: {busy.device} {busy.name} đã có cable khác trong NetBox (không đổi)', dev)
            continue
        # cable của sơ đồ mạng giữa 2 interface tạm (eth0...) của đúng cặp thiết bị -> chuyển sang cổng thật
        moved = None
        for c in Cable.objects.filter(terminations___device=dev).filter(terminations___device=peer).distinct():
            a = [t for t in c.a_terminations if isinstance(t, Interface)]
            b = [t for t in c.b_terminations if isinstance(t, Interface)]
            if len(a) == 1 and len(b) == 1 and _placeholder_iface(a[0]) and _placeholder_iface(b[0]):
                moved = (c, a[0], b[0])
                break
        if moved:
            c, a, b = moved
            c.snapshot()
            c.a_terminations, c.b_terminations = ([local], [remote]) if a.device_id == dev.pk else ([remote], [local])
            c.full_clean()
            c.save()
            stats['cable_moved'] += 1
            changes.append(f'cable {a.name}/{b.name} -> {local.name}/{remote.name}')
            log('success', f'[CABLE] {what}: chuyển cable của sơ đồ ({a.device} {a.name} ↔ {b.device} {b.name}) sang '
                           'cổng thật', c)
            continue
        cable = Cable(a_terminations=[local], b_terminations=[remote], status='connected',
                      description=f'Scan {nb["proto"].upper()}'[:200])
        cable.full_clean()
        cable.save()
        if tag:
            cable.tags.add(tag)
        stats['cable_new'] += 1
        changes.append(f'cable {local.name} ↔ {peer.name} {remote.name}')
        log('success', f'[CABLE] {what}: tạo cable', cable)
    return changes


def apply_components(dev, comps, log):
    """CPU / RAM / ổ đĩa / mainboard đọc qua SSH -> Inventory item của Device (theo tên; chỉ tạo mới / điền chỗ trống,
    không xoá - linh kiện tháo ra thì sửa tay)."""
    changes = []
    if not isinstance(dev, Device) or not comps:
        return changes
    tag = _tag()
    have = {i.name: i for i in InventoryItem.objects.filter(device=dev)}
    for c in comps:
        name = (c.get('name') or '')[:64]
        if not name:
            continue
        mfr = None
        if c.get('vendor'):
            mfr = Manufacturer.objects.filter(name__iexact=norm_vendor(c['vendor'])[:100]).first()
        fields = {'part_id': (c.get('model') or '')[:50], 'serial': (c.get('serial') or '')[:50],
                  'description': ' · '.join(x for x in (c.get('model'), c.get('descr')) if x)[:200]}
        item = have.get(name)
        if item is None:
            item = InventoryItem(device=dev, name=name, manufacturer=mfr, discovered=True, **fields)
            item.full_clean()
            item.save()
            if tag:
                item.tags.add(tag)
            changes.append(f'inventory {name}')
            log('success', f'[HARDWARE] {dev.name}: {name} · {fields["description"]}', item)
            continue
        diff = {k: v for k, v in fields.items() if v and not getattr(item, k)}
        if item.serial and fields['serial'] and item.serial != fields['serial']:
            log('warning', f'[HARDWARE] {dev.name}: {name} serial thực tế {fields["serial"]} khác NetBox '
                           f'{item.serial} (linh kiện đã thay? không ghi đè)', item)
        if diff:
            item.snapshot()
            for k, v in diff.items():
                setattr(item, k, v)
            item.full_clean()
            item.save()
            changes.append(f'inventory {name}: ' + ', '.join(diff))
    return changes


# ----------------------------------------------------------------------------------------------- bảng MAC / ARP
def _set_mac(itf, mac, log, why):
    if itf.primary_mac_address_id:
        return False
    m = MACAddress.objects.filter(mac_address=mac, assigned_object_type=ContentType.objects.get_for_model(itf),
                                  assigned_object_id=itf.pk).first()
    if m is None:
        m = MACAddress(mac_address=mac, assigned_object=itf)
        m.full_clean()
        m.save()
    itf.snapshot()
    itf.primary_mac_address = m
    itf.save()
    log('info', f'[MAC] {itf.parent_object} {itf.name}: MAC {mac} ({why})', itf)
    return True


def apply_arp(arp, log, stats):
    """{ip: mac} từ bảng ARP -> MAC của interface mang IP đó (chỉ khi interface chưa có MAC)."""
    changes = []
    for ip, mac in arp.items():
        addr = IPAddress.objects.filter(address__net_host=ip).exclude(assigned_object_id=None).first()
        itf = addr.assigned_object if addr is not None else None
        if itf is None or not hasattr(itf, 'primary_mac_address_id'):
            continue
        if _set_mac(itf, mac, log, f'bảng ARP, IP {ip}'):
            stats['arp_mac'] += 1
            changes.append(f'MAC {mac} -> {itf.parent_object} {itf.name}')
    return changes


def apply_fdb(switch, fdb, uplinks, log, stats):
    """Bảng MAC của switch -> Cable cổng switch ↔ máy (chỉ cổng có đúng 1 MAC lạ, không phải uplink)."""
    if not isinstance(switch, Device) or not fdb:
        return []
    changes = []
    tag = _tag()
    ct = ContentType.objects.get_for_model(Interface)
    own = {str(m).upper() for m in MACAddress.objects.filter(
        assigned_object_type=ct, assigned_object_id__in=switch.interfaces.values('pk')).values_list('mac_address',
                                                                                                    flat=True)}
    up = {norm_if(u) for u in uplinks}
    by_port = defaultdict(set)
    for e in fdb:
        if e['mac'] not in own:
            by_port[e['port']].add(e['mac'])
    for port, macs in sorted(by_port.items()):
        where = f'{switch.name} {port}'
        if norm_if(port) in up:
            stats['fdb_uplink'] += 1
            continue
        if len(macs) > 1:
            stats['fdb_multi'] += 1
            log('info', f'[PORT] {where}: {len(macs)} MAC (uplink / AP / hub / điện thoại IP có máy phía sau) -> '
                        'không tự nối cable', switch)
            continue
        mac = next(iter(macs))
        m = MACAddress.objects.filter(mac_address=mac, assigned_object_type=ct).first()
        host_itf = m.assigned_object if m is not None else None
        if host_itf is None:
            stats['fdb_unknown'] += 1
            log('info', f'[PORT] {where}: MAC {mac} chưa có trong NetBox (máy chưa được quét / không lấy được MAC)',
                switch)
            continue
        if host_itf.device_id == switch.pk:
            continue
        sw_itf = _find_iface(switch, port)
        what = f'{where} ↔ {host_itf.device} {host_itf.name} (MAC {mac})'
        if sw_itf is None:
            stats['nb_noif'] += 1
            log('warning', f'[CABLE] {what}: switch chưa có interface {port} trong NetBox', switch)
            continue
        if sw_itf.cable_id and sw_itf.cable_id == host_itf.cable_id:
            stats['cable_ok'] += 1
            continue
        if sw_itf.cable_id or host_itf.cable_id:
            busy = sw_itf if sw_itf.cable_id else host_itf
            stats['cable_conflict'] += 1
            log('warning', f'[CABLE] {what}: {busy.device} {busy.name} đã có cable khác (không đổi)', switch)
            continue
        cable = Cable(a_terminations=[sw_itf], b_terminations=[host_itf], status='connected',
                      description='Scan MAC table')
        cable.full_clean()
        cable.save()
        if tag:
            cable.tags.add(tag)
        stats['cable_mac'] += 1
        changes.append(f'cable {port} ↔ {host_itf.device}')
        log('success', f'[CABLE] {what}: tạo cable theo bảng MAC', cable)
    return changes


# ----------------------------------------------------------------------------------------------- cụm + VM
def apply_virtualization(host, virt, log, stats, create_vms=True):
    """host: Device / VM đang quét; virt: sshprobe.parse_virt(). Tạo cụm (Proxmox: tên cụm thật; KVM / ESXi đơn lẻ:
    tên máy), gắn host vào cụm, tạo / điền VM."""
    if not virt:
        return []
    changes = []
    tname, tslug = VIRT_TYPE[virt['kind']]
    ctype = ClusterType.objects.filter(slug=tslug).first()
    if ctype is None:
        ctype = ClusterType(name=tname, slug=tslug)
        ctype.full_clean()
        ctype.save()
    site = getattr(host, 'site', None)
    cname = (virt.get('cluster') or str(host))[:100]
    cluster = Cluster.objects.filter(name=cname).first()
    if cluster is None:
        cluster = Cluster(name=cname, type=ctype, status='active', scope=site,
                          comments=f'Tạo tự động bởi Scan từ {host} ({tname}).')
        cluster.full_clean()
        cluster.save()
        if _tag():
            cluster.tags.add(_tag())
        stats['cluster_new'] += 1
        changes.append(f'cluster {cname}')
        log('success', f'[CLUSTER] Tạo cụm {cname} ({tname})', cluster)

    def join(dev):
        if isinstance(dev, Device) and not dev.cluster_id:
            dev.refresh_from_db()
            dev.snapshot()
            dev.cluster = cluster
            try:
                dev.full_clean()
                dev.save()
                changes.append(f'{dev} -> cluster {cluster}')
                log('info', f'[CLUSTER] {dev} thuộc cụm {cluster}', dev)
            except Exception as exc:
                dev.refresh_from_db()
                log('warning', f'[CLUSTER] Không gắn được {dev} vào cụm {cluster}: {exc}', dev)
        return dev if isinstance(dev, Device) and dev.cluster_id == cluster.pk else None

    me = join(host)
    nodes = {}
    for n in virt.get('nodes') or []:
        d = Device.objects.filter(name__iexact=n).first() or Device.objects.filter(name__istartswith=f'{n}.').first()
        nodes[n.lower()] = join(d) if d else None
    seen = set()
    tag = _tag()
    for v in virt.get('vms') or []:
        name = v['name'][:64]
        seen.add(name.lower())
        node = nodes.get((v.get('node') or '').lower()) if v.get('node') else me
        vm = VirtualMachine.objects.filter(cluster=cluster, name__iexact=name).first()
        if vm is None:
            vm = VirtualMachine.objects.filter(cluster__isnull=True, name__iexact=name).first()
        if vm is None:
            if not create_vms:
                stats['vm_skipped'] += 1
                log('info', f'[VM] {name} trên {cluster}: chưa có trong NetBox (tạo VM đang tắt)', host)
                continue
            vm = VirtualMachine(name=name, cluster=cluster, site=getattr(cluster, '_site', None) or site, device=node,
                                status=v.get('status') or 'active', vcpus=v.get('vcpus'), memory=v.get('memory_mb'),
                                comments=f'Tạo tự động bởi Scan từ {host} ({tname}).')
            vm.full_clean()
            vm.save()
            if tag:
                vm.tags.add(tag)
            stats['vm_new'] += 1
            changes.append(f'VM {name}')
            log('success', f'[VM] Tạo {name} ({v.get("status") or "active"}, {v.get("vcpus") or "?"} vCPU, '
                           f'{v.get("memory_mb") or "?"} MB) trên {cluster}', vm)
            continue
        vm.snapshot()
        diff = []
        if vm.cluster_id is None:
            vm.cluster = cluster
            diff.append(f'cluster={cluster}')
        if node and not vm.device_id:
            vm.device = node
            diff.append(f'host={node}')
        for field, val in (('vcpus', v.get('vcpus')), ('memory', v.get('memory_mb'))):
            if val and not getattr(vm, field):
                setattr(vm, field, val)
                diff.append(f'{field}={val}')
        if v.get('status') and vm.status in ('active', 'offline') and vm.status != v['status']:
            diff.append(f'status {vm.status}->{v["status"]}')
            vm.status = v['status']
        if diff:
            try:
                vm.full_clean()
                vm.save()
                stats['vm_updated'] += 1
                changes.append(f'VM {name}: {", ".join(diff)}')
                log('info', f'[VM] {name}: {", ".join(diff)}', vm)
            except Exception as exc:
                log('warning', f'[VM] {name}: không cập nhật được ({exc})', vm)
        else:
            stats['vm_ok'] += 1
    # VM có trong NetBox của cụm này mà không còn thấy trên máy ảo hoá: chỉ báo (không xoá / không đổi)
    if virt['kind'] != 'proxmox' or not virt.get('nodes') or me is not None:
        for vm in VirtualMachine.objects.filter(cluster=cluster).exclude(status='offline'):
            if vm.name.lower() not in seen and (virt['kind'] == 'proxmox' or vm.device_id in (None, getattr(me, 'pk', None))):
                stats['vm_missing'] += 1
                log('warning', f'[VM] {vm.name} có trong NetBox (cụm {cluster}) nhưng không thấy trên máy ảo hoá', vm)
    return changes
