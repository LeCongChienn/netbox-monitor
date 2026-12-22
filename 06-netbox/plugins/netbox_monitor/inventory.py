"""Tag job Inventory: dữ liệu thu qua SSH (sshprobe.parse -> 'inventory') -> cập nhật đối tượng NetBox.

Nguyên tắc (NetBox vẫn là nguồn sự thật):
  - Chỉ THÊM / ĐIỀN chỗ trống, không xoá gì; giá trị khác với NetBox mà không được phép ghi đè thì chỉ ghi log.
  - Mọi thay đổi qua snapshot() + save() -> có changelog (user healthcheck), event rule vẫn chạy.
  - Platform: chỉ gán Platform đã có (khớp ID hệ điều hành, vd. ubuntu / debian / rhel), không tự tạo.
  - IP đã gắn cho máy khác: không đụng tới, chỉ cảnh báo.
"""
import re

from django.contrib.contenttypes.models import ContentType
from django.utils.text import slugify

from dcim.models import Device, Interface, MACAddress, Platform
from ipam.models import IPAddress
from virtualization.models import VMInterface

TAG_DISCOVERED = 'discovered'


def _platform(inv):
    os_id = (inv.get('os_id') or '').lower()
    if not os_id:
        return None
    for q in ({'slug': os_id}, {'slug__startswith': os_id}, {'name__iexact': os_id}, {'name__istartswith': os_id}):
        p = Platform.objects.filter(**q).first()
        if p:
            return p
    if os_id in ('rhel', 'centos', 'rocky', 'almalinux', 'fedora', 'debian', 'ubuntu', 'alpine', 'arch', 'opensuse'):
        return Platform.objects.filter(slug='linux').first()
    return None


def _save(obj, changes, log, what):
    obj.full_clean()
    obj.save()
    changes.append(what)
    log('info', f'Inventory: {what}', obj)


def apply(obj, data, job, log):
    """obj: Device / VM; data: kết quả sshprobe.parse; job: TagJob inventory; log(level, msg, obj).
    Trả về danh sách thay đổi (chuỗi)."""
    inv = data.get('inventory') or {}
    changes = []
    is_dev = isinstance(obj, Device)

    # ---- máy: platform, tài nguyên VM, serial
    obj.refresh_from_db()
    obj.snapshot()
    diff = []
    if job.update_platform:
        p = _platform(inv)
        if p and obj.platform_id != p.pk:
            obj.platform = p
            diff.append(f'platform={p}')
        elif not p and inv.get('os_name') and not obj.platform_id:
            log('info', f'Inventory: OS "{inv["os_name"]}" chưa có Platform tương ứng trong NetBox (slug '
                        f'"{inv.get("os_id")}") -> chưa gán', obj)
    if not is_dev and job.update_resources:
        new = {'vcpus': data.get('ncpu'), 'memory': data.get('mem_mb')}
        if not obj.virtualdisks.exists():
            new['disk'] = data.get('disk_mb')
        for k, v in new.items():
            if v and getattr(obj, k) != v:
                setattr(obj, k, v)
                diff.append(f'{k}={v}')
    if is_dev and job.update_serial and inv.get('serial'):
        if not obj.serial:
            obj.serial = inv['serial'][:50]
            diff.append(f'serial={obj.serial}')
        elif obj.serial != inv['serial'][:50]:
            log('warning', f'Inventory: serial thực tế "{inv["serial"]}" khác NetBox "{obj.serial}" (không ghi đè)', obj)
    if diff:
        _save(obj, changes, log, ', '.join(diff))

    # ---- interface, MAC, IP
    if not (job.update_interfaces or job.update_ips):
        return changes
    itf_model = Interface if is_dev else VMInterface
    parent = {'device': obj} if is_dev else {'virtual_machine': obj}
    existing = {i.name: i for i in itf_model.objects.filter(**parent)}
    ct = ContentType.objects.get_for_model(itf_model)
    discovered = None
    by_mac = {str(i.primary_mac_address.mac_address).upper(): i for i in existing.values()
              if i.primary_mac_address_id and i.primary_mac_address}
    for name, info in sorted((inv.get('interfaces') or {}).items()):
        itf = existing.get(name)
        old = by_mac.get((info.get('mac') or '').upper()) if itf is None else None
        if old is not None and re.fullmatch(r'eth\d+', old.name) and not re.fullmatch(r'eth\d+', name) and \
                job.update_interfaces:
            # interface tạm do Scan tạo (eth0, cùng MAC) -> đổi sang tên thật thay vì tạo interface trùng
            old.snapshot()
            prev, old.name = old.name, name[:64]
            if info.get('speed') and is_dev and not old.speed:
                old.speed = info['speed'] * 1000
            old.full_clean()
            old.save()
            existing.pop(prev, None)
            existing[name] = itf = old
            changes.append(f'interface {prev} -> {name}')
            log('info', f'Inventory: đổi tên interface {prev} -> {name} (cùng MAC {info["mac"]})', obj)
        if itf is None:
            if not job.update_interfaces:
                continue
            kwargs = dict(parent, name=name[:64], mtu=info.get('mtu'), enabled=info.get('enabled', True))
            if is_dev:
                kwargs['type'] = 'other' if info.get('physical') else 'virtual'
                if info.get('speed'):
                    kwargs['speed'] = info['speed'] * 1000          # Mbps -> Kbps
            itf = itf_model(**kwargs)
            itf.full_clean()
            itf.save()
            existing[name] = itf
            changes.append(f'interface {name}')
            log('success', f'Inventory: tạo interface {name}', obj)
        if job.update_interfaces and info.get('mac') and not itf.primary_mac_address_id:
            mac = MACAddress.objects.filter(mac_address=info['mac'], assigned_object_type=ct,
                                            assigned_object_id=itf.pk).first()
            if mac is None:
                mac = MACAddress(mac_address=info['mac'], assigned_object=itf)
                mac.full_clean()
                mac.save()
            itf.snapshot()
            itf.primary_mac_address = mac
            itf.save()
            changes.append(f'{name} MAC {info["mac"]}')
            log('info', f'Inventory: {name} MAC {info["mac"]}', obj)
        if not job.update_ips:
            continue
        for cidr in info.get('ips') or []:
            host = cidr.split('/')[0]
            ip = IPAddress.objects.filter(address__net_host=host, vrf__isnull=True).first()
            if ip is None:
                ip = IPAddress(address=cidr, status='active', assigned_object=itf,
                               description=f'Inventory (SSH) · {inv.get("hostname") or obj}'[:200])
                ip.full_clean()
                ip.save()
                if discovered is None:
                    from extras.models import Tag
                    discovered = Tag.objects.filter(slug=TAG_DISCOVERED).first()
                if discovered:
                    ip.tags.add(discovered)
                changes.append(f'IP {cidr} -> {name}')
                log('success', f'Inventory: tạo IP {cidr} trên {name}', obj)
            elif ip.assigned_object_id is None:
                ip.snapshot()
                ip.assigned_object = itf
                ip.save()
                changes.append(f'IP {ip.address} -> {name}')
                log('success', f'Inventory: gắn IP {ip.address} vào {name}', obj)
            elif ip.assigned_object != itf:
                other = getattr(ip.assigned_object, 'parent_object', None) or ip.assigned_object
                if other != obj:
                    log('warning', f'Inventory: IP {host} đang gắn cho {other} trong NetBox (không đổi)', obj)
    return changes


def summary(data):
    inv = data.get('inventory') or {}
    bits = [inv.get('hostname'), inv.get('os_name'), inv.get('kernel')]
    if data.get('ncpu'):
        bits.append(f'{data["ncpu"]} vCPU')
    if data.get('mem_mb'):
        bits.append(f'{round(data["mem_mb"] / 1024, 1)} GB RAM')
    if inv.get('model'):
        bits.append(f'{inv.get("vendor", "")} {inv["model"]}'.strip())
    bits.append(f'{len(inv.get("interfaces") or {})} interfaces')
    return ' · '.join(b for b in bits if b)


def safe_name(text):
    return re.sub(r'[^\w.\-]', '-', text or '')[:64] or slugify(text or 'host')
