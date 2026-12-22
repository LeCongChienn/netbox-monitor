"""Phần dùng chung của Scan (scripts/network_discovery.py) và trang duyệt máy mới (scan_views.ScanReviewView).

Phân biệt máy CỦA MÌNH với hệ thống BÊN NGOÀI chạy chung dải mạng:
  managed  : IP đã gắn cho Device/VM trong NetBox -> Scan tự cập nhật thông tin
  ours     : chứng minh được là của mình -> chờ duyệt, tick sẵn
               - đăng nhập được bằng SSH KEY của mình (bên ngoài không có khoá công khai của mình)
               - trả lời SNMP v3 có xác thực (authNoPriv / authPriv) bằng credential của mình
               - nằm trong IP Range gắn tag "managed"
  unknown  : có trả lời nhưng không chứng minh được -> chờ duyệt, KHÔNG tick sẵn
  external : IP Range gắn tag "external", hoặc người dùng đã đánh dấu (nhớ theo IP + SSH host key) -> bỏ qua

Credential lộ bí mật khi gửi đi (mật khẩu SSH, community SNMP v2c) CHỈ dùng cho máy managed hoặc nằm trong
IP Range "managed": thử lên máy lạ = gửi mật khẩu cho người khác. SSH key / SNMP v3 có xác thực thì an toàn
(khoá riêng / mật khẩu v3 không bao giờ rời NetBox).
"""
import ipaddress
import re
from types import SimpleNamespace

from django.db import transaction
from django.utils import timezone

from dcim.models import Device, DeviceRole, DeviceType, Interface, MACAddress, Manufacturer, Platform, Site
from extras.models import Tag
from ipam.models import IPAddress, IPRange
from virtualization.models import VirtualMachine, VMInterface

from . import inventory
from .models import ScanCandidate, TagJob

TAG_DISCOVERED, TAG_MANAGED, TAG_EXTERNAL = 'discovered', 'managed', 'external'
WINDOWS_PORTS = {135, 445, 3389}
# Inventory SSH lúc tạo / cập nhật máy: ghi mọi thứ (chỉ điền chỗ trống, không xoá gì - xem inventory.apply)
FULL_INVENTORY = SimpleNamespace(update_platform=True, update_resources=True, update_serial=True,
                                 update_interfaces=True, update_ips=True)

# đoán platform: (regex trên sysDescr / dấu hiệu, từ khoá tìm trong tên/slug Platform của NetBox)
PLATFORM_HINTS = [
    (re.compile(r'windows', re.I), ('windows',)),
    (re.compile(r'ubuntu', re.I), ('ubuntu',)),
    (re.compile(r'debian', re.I), ('debian',)),
    (re.compile(r'routeros|mikrotik', re.I), ('routeros', 'router')),
    (re.compile(r'cisco|ios', re.I), ('cisco', 'ios')),
    (re.compile(r'alpine', re.I), ('alpine',)),
]


# ----------------------------------------------------------------------------- phân loại
def secret_safe_ssh(cred):
    """SSH credential gửi tới máy lạ mà không lộ bí mật: chỉ xác thực bằng khoá."""
    return cred.auth_type in ('key_file', 'private_key')


def secret_safe_snmp(spec):
    """SNMP v3 có xác thực: mật khẩu không đi trên đường truyền. v2c = community gửi dạng rõ."""
    return spec.get('version') == '3' and spec.get('level') in ('authNoPriv', 'authPriv')


class RangeMarks:
    """IP Range gắn tag managed / external (chia một dải mạng dùng chung cho nhiều hệ thống)."""

    def __init__(self):
        self.ranges = []
        for r in IPRange.objects.filter(tags__slug__in=[TAG_MANAGED, TAG_EXTERNAL]).prefetch_related('tags').distinct():
            slugs = {t.slug for t in r.tags.all()}
            mark = TAG_EXTERNAL if TAG_EXTERNAL in slugs else TAG_MANAGED     # gắn cả hai -> coi là bên ngoài
            self.ranges.append((int(r.start_address.ip), int(r.end_address.ip), mark, r))

    def mark(self, ip):
        n = int(ipaddress.ip_address(ip))
        hit = None
        for lo, hi, mark, r in self.ranges:
            if lo <= n <= hi:
                if mark == TAG_EXTERNAL:
                    return mark, r
                hit = (mark, r)
        return hit or (None, None)


# ----------------------------------------------------------------------------- mô tả / gợi ý
def describe(r):
    bits = []
    ident = r.get('ident') or {}
    if ident.get('name') or ident.get('kind'):
        bits.append(' '.join(x for x in (ident.get('name'), ident.get('kind') and f"({ident['kind']})") if x))
    if ident.get('mac'):
        bits.append(f"MAC {ident['mac']}")
    if r.get('dns'):
        bits.append(f"DNS {r['dns']}")
    if r.get('snmp'):
        bits.append(f"SNMP {r['snmp'].get('sysName', '?')} ({(r['snmp'].get('sysDescr') or '')[:60]})")
    if r.get('ssh'):
        bits.append(f"SSH {inventory.summary(r['ssh'])}")
    elif r.get('ssh_banner'):
        bits.append(r['ssh_banner'][:60])
    if r.get('ports'):
        bits.append(f"ports {', '.join(map(str, r['ports']))}")
    acc = [k for k in ('redfish', 'ipmi', 'vmware', 'proxmox', 'winrm', 'web', 'rdp', 'smb')
           if (r.get('access') or {}).get(k)]
    if acc:
        bits.append('access ' + ', '.join(acc))
    if r.get('ping'):
        bits.append(f"ping {r['rtt']:.1f} ms" if r.get('rtt') is not None else 'ping')
    return ' · '.join(bits) or 'alive'


def guess_platform(r):
    inv = (r.get('ssh') or {}).get('inventory') or {}
    p = inventory._platform(inv) if inv else None
    if p:
        return p
    text = (r.get('snmp') or {}).get('sysDescr') or ' '.join(
        filter(None, [inv.get('os_id'), inv.get('os_name')])) or r.get('ssh_banner', '')
    ports = set(r.get('ports') or [])
    if not text and (WINDOWS_PORTS & ports or (r.get('ident') or {}).get('kind') == 'Windows'):
        text = 'windows'
    for rx, keys in PLATFORM_HINTS:
        if rx.search(text):
            for k in keys:
                p = Platform.objects.filter(slug__icontains=k).first() or Platform.objects.filter(
                    name__icontains=k).first()
                if p:
                    return p
            return None
    # chỉ biết "Linux" chung chung (sysDescr Linux / cổng SSH) -> chỉ nhận Platform có slug đúng "linux"
    if re.search(r'linux', text, re.I) or (not text and 22 in ports):
        return Platform.objects.filter(slug='linux').first()
    return None


def host_name(r):
    ssh_host = ((r.get('ssh') or {}).get('inventory') or {}).get('hostname', '')
    name = ((r.get('snmp') or {}).get('sysName') or ssh_host.split('.')[0] or (r.get('ident') or {}).get('name')
            or (r.get('dns') or '').split('.')[0] or f"host-{r['ip'].replace('.', '-')}")
    return re.sub(r'[^\w.\-]', '-', name)[:64]


def ssh_job(cred_id):
    """Tag job Monitor đang bật dùng đúng SSH credential đã đăng nhập được (vd. tag monitor-ssh)."""
    if not cred_id:
        return None
    return TagJob.objects.filter(job_type='monitor', enabled=True, method='ssh',
                                 ssh_credential_id=cred_id).select_related('tag').first()


def mon_fields(r):
    if r.get('ssh'):
        # có tag job SSH -> để tag job quyết định (gỡ tag là đổi cách giám sát); không có -> ghi đè trên máy
        return {} if ssh_job(r.get('ssh_cred')) else {'mon_method': 'ssh'}
    if r.get('snmp'):
        return {'mon_method': 'snmp'}
    if r.get('ports'):
        return {'mon_method': 'tcp', 'mon_ports': ','.join(map(str, r['ports']))}
    return {'mon_method': 'icmp'}


def kind_for_network(cidrs, choice='auto', vm_cluster=None):
    """auto: dải mạng có nhiều VM hơn Device (bỏ adapter ảo phía host, vd. VMnet8) -> VM trong cluster của chúng."""
    from collections import Counter
    choice = (choice or 'auto').lower()
    if choice == 'device':
        return 'device', None
    if choice == 'vm':
        return 'vm', vm_cluster
    vms, devs, hypervisors = Counter(), 0, set()
    ips = IPAddress.objects.none()
    for cidr in cidrs:
        ips = ips | IPAddress.objects.filter(address__net_host_contained=cidr)
    for ip in ips:
        o = ip.assigned_object
        if isinstance(o, VMInterface) and o.virtual_machine.cluster_id:
            vms[o.virtual_machine.cluster] += 1
        elif isinstance(o, Interface) and o.type == 'virtual':
            hypervisors.add(o.device_id)        # adapter ảo phía host (VMnet1/8...) -> mạng của hypervisor
        elif isinstance(o, Interface):
            devs += 1
    if vms and sum(vms.values()) >= devs:
        return 'vm', vms.most_common(1)[0][0]
    if hypervisors and not devs:
        hosted = Counter(vm.cluster for vm in VirtualMachine.objects.filter(device_id__in=hypervisors,
                                                                             cluster__isnull=False))
        if hosted:
            return 'vm', hosted.most_common(1)[0][0]
        if vm_cluster:
            return 'vm', vm_cluster
    return 'device', None


def slim_ssh(data):
    """Chỉ giữ phần cần để tạo máy (bỏ bộ đếm traffic / nhiệt độ...) khi lưu vào hàng chờ."""
    if not data:
        return None
    return {k: data.get(k) for k in ('inventory', 'ncpu', 'mem_mb', 'disk_mb')}


# ----------------------------------------------------------------------------- tạo máy khi duyệt
class ApproveError(Exception):
    pass


def _tag(slug, color='2196f3', desc=''):
    tag, _ = Tag.objects.get_or_create(slug=slug, defaults={'name': slug, 'color': color, 'description': desc})
    return tag


@transaction.atomic
def create_host(cand, kind=None, cluster=None, site=None, monitor=False, log=None):
    """Tạo Device/VM + interface + IP (Primary IPv4) từ một ScanCandidate, áp thông tin SSH nếu có.
    Trả về đối tượng đã tạo; lỗi nghiệp vụ -> ApproveError (không ghi gì)."""
    log = log or (lambda level, msg, obj=None: None)
    r = dict(cand.info or {}, ip=cand.address)
    kind = kind or cand.kind
    cluster = cluster or cand.cluster
    name = cand.name or host_name(r)
    twin = Device.objects.filter(name__iexact=name).first() or VirtualMachine.objects.filter(name__iexact=name).first()
    if twin:
        raise ApproveError(f"{cand.address}: tên '{name}' trùng {twin._meta.verbose_name} '{twin}' đã có. Nếu IP này "
                           f"thuộc máy đó, gắn IP vào interface của nó; nếu không, sửa tên máy kia trước")
    ip = IPAddress.objects.filter(address__net_host=cand.address).first()
    if ip is not None and ip.assigned_object_id:
        raise ApproveError(f'{cand.address} đã gắn cho {ip.assigned_object} trong NetBox')
    if kind == 'vm' and cluster is None:
        raise ApproveError(f'{cand.address}: tạo VM cần chọn cluster')
    prefix = cand.prefix
    site = site or cand.site or (prefix.scope if prefix is not None and isinstance(prefix.scope, Site) else None) \
        or Site.objects.order_by('pk').first()
    if kind == 'device' and site is None:
        raise ApproveError('Chưa có Site nào trong NetBox để đặt Device')

    now = timezone.now()
    discovered = _tag(TAG_DISCOVERED, desc='Tạo tự động bởi Scan')
    role, _ = DeviceRole.objects.get_or_create(slug='discovered', defaults={
        'name': 'Discovered (unclassified)', 'color': 'ffc107', 'vm_role': True,
        'description': 'Máy do Scan tạo, cần phân loại lại'})
    platform = guess_platform(r)
    if platform is None and (r.get('ident') or {}).get('kind') == 'Windows':
        platform, _ = Platform.objects.get_or_create(slug='windows', defaults={'name': 'Windows'})
    common = dict(name=name, role=role, platform=platform, status='active', description=describe(r)[:200],
                  comments=f'Tạo bởi Scan, duyệt ngày {now:%Y-%m-%d %H:%M}'
                           + (f' (dải {r.get("net") or prefix.prefix})' if prefix is not None or r.get('net') else '')
                           + f'. Lý do nhận là máy của mình: {cand.reason or cand.get_category_display()}.')
    if kind == 'vm':
        obj = VirtualMachine(cluster=cluster, site=getattr(cluster, '_site', None) or site, **common)
    else:
        mfr, _ = Manufacturer.objects.get_or_create(slug='generic', defaults={'name': 'Generic'})
        dtype, _ = DeviceType.objects.get_or_create(slug='generic-discovered', defaults={
            'manufacturer': mfr, 'model': 'Thiết bị phát hiện (chưa rõ model)', 'u_height': 0})
        obj = Device(device_type=dtype, site=site, **common)
    obj.full_clean()
    obj.save()

    # interface mang IP: lấy đúng tên từ SSH (vd. ens33) nếu biết, không thì eth0
    ifname = 'eth0'
    for n, info in (((r.get('ssh') or {}).get('inventory') or {}).get('interfaces') or {}).items():
        if any(c.split('/')[0] == cand.address for c in info.get('ips') or []):
            ifname = n[:64]
            break
    itf = VMInterface(virtual_machine=obj, name=ifname) if kind == 'vm' else Interface(device=obj, name=ifname,
                                                                                       type='other')
    itf.full_clean()
    itf.save()
    mac = (r.get('ident') or {}).get('mac')
    if mac:
        m = MACAddress(mac_address=mac, assigned_object=itf)
        m.full_clean()
        m.save()
        itf.snapshot()
        itf.primary_mac_address = m
        itf.save()
    if ip is None:
        plen = prefix.prefix.prefixlen if prefix is not None else (r.get('plen') or 32)
        dns = r.get('dns') or ''
        ip = IPAddress(address=f'{cand.address}/{plen}', vrf=getattr(prefix, 'vrf', None), status='active',
                       dns_name=dns[:255] if re.match(r'^[\w.-]+$', dns) else '',
                       description=f'Scan {now:%Y-%m-%d}'[:200])
        ip.full_clean()
        ip.save()
        ip.tags.add(discovered)
    else:
        ip.snapshot()
    ip.assigned_object = itf
    ip.save()
    obj.snapshot()
    obj.primary_ip4 = ip
    obj.custom_field_data.update(mon_fields(r))
    obj.save()
    obj.tags.add(discovered)
    if monitor:
        job = ssh_job(r.get('ssh_cred'))
        mon = job.tag if job else Tag.objects.filter(slug='monitor').first()
        if mon:
            obj.tags.add(mon)
    if r.get('ssh'):
        inventory.apply(obj, r['ssh'], FULL_INVENTORY, log)
    return obj


def candidate_counts():
    out = {'ours': 0, 'unknown': 0}
    for row in ScanCandidate.objects.filter(status='pending').values_list('category', flat=True):
        out[row] = out.get(row, 0) + 1
    return out
