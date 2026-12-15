"""Proxmox VE — CHỈ ĐỌC qua REST API bằng API token (role PVEAuditor, không cần mật khẩu, không có phiên).

Thu thập: cluster, node (host), VM QEMU + container LXC: vCPU, RAM, disk, NIC/MAC, VLAN (tag=), IP.
IP: lấy từ cấu hình cloud-init / LXC (ip=...). Hỏi QEMU guest agent (network-get-interfaces) chỉ khi bật
`guest_agent: true` — mặc định TẮT để không chạm vào guest OS.
Proxmox API không có serial phần cứng của node -> host khớp sang Device theo TÊN.
"""
import logging
import re

from ..safety import AuthError, ReadOnlySession, SourceError

log = logging.getLogger('collector.proxmox')

DISK_KEY = re.compile(r'^(scsi|virtio|sata|ide|efidisk|tpmstate|rootfs|mp)\d*$')
NET_KEY = re.compile(r'^net\d+$')


def _kv(text):
    """'virtio=AA:BB,bridge=vmbr0,tag=10' -> dict (phần tử đầu không có '=' -> key '_')."""
    out = {}
    for part in (text or '').split(','):
        k, sep, v = part.partition('=')
        if sep:
            out[k.strip()] = v.strip()
        elif part.strip():
            out.setdefault('_', part.strip())
    return out


def _size_mb(size):
    m = re.match(r'^(\d+(?:\.\d+)?)([KMGT]?)$', str(size or '').strip(), re.I)
    if not m:
        return None
    mult = {'': 1 / (1024 * 1024), 'K': 1 / 1024, 'M': 1, 'G': 1024, 'T': 1024 * 1024}[m.group(2).upper()]
    return int(float(m.group(1)) * mult)


def collect(target, breaker, secret):
    url = target['url'].rstrip('/')
    http = ReadOnlySession(url, breaker, verify=target.get('verify_tls', True), timeout=target.get('timeout', 20),
                           delay=target.get('delay', 0.1), name=f"proxmox:{target['name']}")
    token_id = target.get('token_id') or secret(target, 'token_id')
    http.s.headers['Authorization'] = f"PVEAPIToken={token_id}={secret(target, 'token_secret')}"
    api = '/api2/json'
    try:
        def get(path, ok404=False):
            return (http.get_json(api + path, ok404=ok404) or {}).get('data')

        status = get('/cluster/status') or []
        cname = next((s.get('name') for s in status if s.get('type') == 'cluster'), None)
        nodes = [s for s in (get('/nodes') or [])]
        cluster = target.get('cluster_name') or cname or (nodes[0]['node'] if len(nodes) == 1 else target['name'])
        hosts = [{'name': n['node'], 'serial': None, 'cluster': cluster, 'status': n.get('status'),
                  'source': f"proxmox:{target['name']}"} for n in nodes]
        vms = []
        for r in get('/cluster/resources?type=vm') or []:
            if r.get('template'):
                continue
            kind, node, vmid = r.get('type'), r.get('node'), r.get('vmid')
            if kind not in ('qemu', 'lxc'):
                continue
            conf = get(f'/nodes/{node}/{kind}/{vmid}/config', ok404=True) or {}
            vms.append(_vm(target, cluster, r, conf, kind, http, api))
        return {'clusters': [{'name': cluster, 'type': 'proxmox', 'source': f"proxmox:{target['name']}",
                              'target': target}],
                'hosts': hosts, 'vms': vms}
    except (AuthError, SourceError):
        raise
    except Exception as exc:
        raise SourceError(f"proxmox:{target['name']}: {type(exc).__name__}: {exc}") from None
    finally:
        http.close()


def _vm(target, cluster, r, conf, kind, http, api):
    node, vmid = r['node'], r['vmid']
    uuid = _kv(conf.get('smbios1')).get('uuid') if kind == 'qemu' else None
    if kind == 'qemu':
        vcpus = conf.get('vcpus') or int(conf.get('sockets', 1)) * int(conf.get('cores', 1))
    else:
        vcpus = conf.get('cores') or r.get('maxcpu') or 1
    memory = int(conf.get('memory') or (r.get('maxmem') or 0) // (1024 * 1024)) or None
    disks = []
    for k, v in sorted(conf.items()):
        if not DISK_KEY.match(k):
            continue
        d = _kv(v)
        if d.get('media') == 'cdrom' or k.startswith(('efidisk', 'tpmstate')):
            continue
        mb = _size_mb(d.get('size'))
        if mb:
            disks.append({'name': k, 'size_mb': mb, 'backing': d.get('_', '')})
    nics = []
    for k, v in sorted(conf.items()):
        if not NET_KEY.match(k):
            continue
        n = _kv(v)
        mac = n.get('hwaddr') or next((n[m] for m in ('virtio', 'e1000', 'e1000e', 'vmxnet3', 'rtl8139') if n.get(m)), '')
        ips = []
        if kind == 'lxc' and n.get('ip') not in (None, '', 'dhcp', 'manual'):
            ips.append(n['ip'])
        cloud = _kv(conf.get(f'ipconfig{k[3:]}'))
        if cloud.get('ip') not in (None, '', 'dhcp'):
            ips.append(cloud['ip'])
        nics.append({'name': n.get('name') or k, 'mac': (mac or '').upper(), 'network': n.get('bridge') or '',
                     'vlan': int(n['tag']) if str(n.get('tag', '')).isdigit() else None, 'ips': ips})
    if kind == 'qemu' and target.get('guest_agent') and r.get('status') == 'running':
        _agent_ips(http, api, node, vmid, nics)
    return {
        'uuid': (uuid or f"proxmox-{target['name']}-{vmid}").lower(), 'name': r.get('name') or f'vm{vmid}',
        'cluster': cluster, 'host': node, 'vcpus': vcpus, 'memory_mb': memory,
        'status': 'active' if r.get('status') == 'running' else 'offline',
        'platform': conf.get('ostype') or '', 'disks': disks, 'nics': nics, 'kind': kind,
        'source': f"proxmox:{target['name']}", 'ref': f'{node}/{kind}/{vmid}',
    }


def _agent_ips(http, api, node, vmid, nics):
    data = (http.get_json(f'{api}/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces', ok404=True) or {}).get('data')
    by_mac = {n['mac']: n for n in nics if n['mac']}
    for iface in ((data or {}).get('result') or []):
        n = by_mac.get((iface.get('hardware-address') or '').upper())
        if not n:
            continue
        for a in iface.get('ip-addresses') or []:
            if a.get('ip-address-type') == 'ipv4' and not a['ip-address'].startswith('127.'):
                cidr = f"{a['ip-address']}/{a.get('prefix', 32)}"
                if cidr not in n['ips']:
                    n['ips'].append(cidr)
