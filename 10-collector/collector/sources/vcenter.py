"""VMware vCenter / ESXi — CHỈ ĐỌC qua vSphere API (pyVmomi).

- Đúng 1 phiên mỗi lần chạy, luôn Disconnect (logout) trong finally.
- Chỉ dùng PropertyCollector (RetrievePropertiesEx / ContinueRetrievePropertiesEx) + ContainerView (tạo rồi
  Destroy ngay) để lấy ĐÚNG các thuộc tính liệt kê dưới đây. Không gọi bất kỳ method nào đổi trạng thái
  (Power*, Snapshot, Migrate, Reconfig...), không dùng Guest Operations (không đăng nhập guest OS).
  IP của VM đọc từ thuộc tính guest.net (do VMware Tools báo lên), không chạy gì trong guest.
- Tài khoản cần role Read-only ở cấp vCenter (propagate).
SOAP đi bằng POST nên ReadOnlySession không áp dụng ở đây: giới hạn bằng danh sách method trong _ALLOWED.
"""
import ipaddress
import logging
import ssl

from ..safety import AuthError, SourceError

log = logging.getLogger('collector.vcenter')

HOST_PROPS = ['name', 'parent', 'hardware.systemInfo', 'summary.hardware.vendor', 'summary.hardware.model',
              'summary.hardware.otherIdentifyingInfo', 'config.network.portgroup', 'runtime.connectionState']
VM_PROPS = ['name', 'config.uuid', 'config.instanceUuid', 'config.template', 'config.hardware.numCPU',
            'config.hardware.memoryMB', 'config.hardware.device', 'config.guestFullName', 'runtime.host',
            'runtime.powerState', 'guest.net']
CLUSTER_PROPS = ['name']
DVPG_PROPS = ['name', 'key', 'config.defaultPortConfig']

# các method vSphere duy nhất collector được gọi (ngoài đăng nhập / đăng xuất)
_ALLOWED = ('RetrieveContent', 'CreateContainerView', 'RetrievePropertiesEx', 'ContinueRetrievePropertiesEx',
            'Destroy')


def _serial_of(props):
    info = props.get('hardware.systemInfo')
    serial = getattr(info, 'serialNumber', None) if info else None
    if not serial:
        for ident in props.get('summary.hardware.otherIdentifyingInfo') or []:
            key = getattr(getattr(ident, 'identifierType', None), 'key', '')
            if key in ('SerialNumberTag', 'ServiceTag', 'EnclosureSerialNumberTag'):
                serial = ident.identifierValue
                break
    return (serial or '').strip() or None


def _collect(content, vim, vmodl, vimtype, props):
    """Lấy props của mọi object vimtype bằng PropertyCollector (phân trang), rồi huỷ ContainerView."""
    view = content.viewManager.CreateContainerView(content.rootFolder, [vimtype], True)
    try:
        trav = vmodl.query.PropertyCollector.TraversalSpec(name='v', path='view', skip=False, type=view.__class__)
        spec = vmodl.query.PropertyCollector.FilterSpec(
            objectSet=[vmodl.query.PropertyCollector.ObjectSpec(obj=view, skip=True, selectSet=[trav])],
            propSet=[vmodl.query.PropertyCollector.PropertySpec(type=vimtype, pathSet=props, all=False)])
        pc = content.propertyCollector
        res = pc.RetrievePropertiesEx([spec], vmodl.query.PropertyCollector.RetrieveOptions(maxObjects=500))
        out = []
        while res:
            for oc in res.objects:
                out.append((oc.obj, {p.name: p.val for p in (oc.propSet or [])}))
            res = pc.ContinueRetrievePropertiesEx(res.token) if res.token else None
        return out
    finally:
        view.Destroy()


def collect(target, breaker, secret):
    try:
        from pyVim.connect import Disconnect, SmartConnect
        from pyVmomi import vim, vmodl
    except ImportError:
        raise SourceError('thiếu thư viện pyvmomi') from None
    host = target['url'].split('://')[-1].rstrip('/').split('/')[0]
    port = 443
    if ':' in host:
        host, port = host.rsplit(':', 1)
    breaker.check()
    kwargs = {}
    if target.get('verify_tls', True) is False:
        kwargs['sslContext'] = ssl._create_unverified_context()
    try:
        si = SmartConnect(host=host, port=int(port), user=target.get('username') or secret(target, 'username'),
                          pwd=secret(target, 'password'), connectionPoolTimeout=target.get('timeout', 30), **kwargs)
    except vim.fault.InvalidLogin:
        breaker.trip(f"vcenter:{target['name']}: sai tài khoản / mật khẩu")
        raise AuthError(f"vcenter:{target['name']}: InvalidLogin") from None
    except vim.fault.NoPermission:
        breaker.trip(f"vcenter:{target['name']}: không có quyền")
        raise AuthError(f"vcenter:{target['name']}: NoPermission") from None
    except Exception as exc:
        raise SourceError(f"vcenter:{target['name']}: {type(exc).__name__}: {exc}") from None
    src = f"vcenter:{target['name']}"
    try:
        content = si.RetrieveContent()
        clusters = {c._moId: p.get('name') for c, p in _collect(content, vim, vmodl, vim.ClusterComputeResource,
                                                                 CLUSTER_PROPS)}
        portgroups = {}                       # tên / key portgroup -> vlan id
        for pg, p in _collect(content, vim, vmodl, vim.dvs.DistributedVirtualPortgroup, DVPG_PROPS):
            vlan = getattr(getattr(p.get('config.defaultPortConfig'), 'vlan', None), 'vlanId', None)
            if isinstance(vlan, int) and 0 < vlan < 4095:
                portgroups[p.get('key')] = (p.get('name'), vlan)
                portgroups[p.get('name')] = (p.get('name'), vlan)
        hosts, host_by_id = [], {}
        for h, p in _collect(content, vim, vmodl, vim.HostSystem, HOST_PROPS):
            parent = p.get('parent')
            cname = clusters.get(getattr(parent, '_moId', None)) or target.get('standalone_cluster') or \
                f"{target['name']}-standalone"
            for pg in p.get('config.network.portgroup') or []:
                vid = getattr(pg.spec, 'vlanId', 0)
                if 0 < vid < 4095:
                    portgroups.setdefault(pg.spec.name, (pg.spec.name, vid))
            rec = {'name': p.get('name'), 'serial': _serial_of(p), 'cluster': cname,
                   'manufacturer': p.get('summary.hardware.vendor'), 'model': p.get('summary.hardware.model'),
                   'status': str(p.get('runtime.connectionState') or ''), 'source': src}
            hosts.append(rec)
            host_by_id[h._moId] = rec
        vms = []
        for vm, p in _collect(content, vim, vmodl, vim.VirtualMachine, VM_PROPS):
            if p.get('config.template') or not p.get('config.instanceUuid'):
                continue
            host = host_by_id.get(getattr(p.get('runtime.host'), '_moId', None)) or {}
            vms.append(_vm(p, host, portgroups, src, vim))
        cl = sorted({h['cluster'] for h in hosts})
        return {'clusters': [{'name': c, 'type': 'vmware', 'source': src, 'target': target} for c in cl],
                'hosts': hosts, 'vms': vms}
    except vim.fault.NoPermission:
        breaker.trip(f'{src}: không có quyền đọc')
        raise AuthError(f'{src}: NoPermission') from None
    except (AuthError, SourceError):
        raise
    except Exception as exc:
        raise SourceError(f'{src}: {type(exc).__name__}: {exc}') from None
    finally:
        try:
            Disconnect(si)
        except Exception as exc:
            log.warning('%s: logout lỗi: %s', src, exc)


def _vm(p, host, portgroups, src, vim):
    disks, nics = [], []
    guest = {}
    for g in p.get('guest.net') or []:
        ips = []
        for a in (getattr(getattr(g, 'ipConfig', None), 'ipAddress', None) or []):
            try:
                ip = ipaddress.ip_interface(f'{a.ipAddress}/{a.prefixLength}')
            except ValueError:
                continue
            if ip.version == 4 and not ip.ip.is_loopback and not ip.ip.is_link_local:
                ips.append(str(ip))
        if g.macAddress:
            guest[g.macAddress.upper()] = ips
    for d in p.get('config.hardware.device') or []:
        label = getattr(getattr(d, 'deviceInfo', None), 'label', '') or f'device-{d.key}'
        if isinstance(d, vim.vm.device.VirtualDisk):
            size = getattr(d, 'capacityInBytes', None) or (d.capacityInKB or 0) * 1024
            disks.append({'name': label, 'size_mb': int(size / (1024 * 1024))})
        elif isinstance(d, vim.vm.device.VirtualEthernetCard):
            b = d.backing
            net = getattr(b, 'deviceName', None)
            port = getattr(b, 'port', None)
            key = getattr(port, 'portgroupKey', None) if port else None
            name, vid = portgroups.get(key) or portgroups.get(net) or (net or key or '', None)
            mac = (d.macAddress or '').upper()
            nics.append({'name': label, 'mac': mac, 'network': name, 'vlan': vid, 'ips': guest.get(mac, [])})
    power = str(p.get('runtime.powerState') or '')
    return {
        'uuid': p['config.instanceUuid'].lower(), 'bios_uuid': (p.get('config.uuid') or '').lower(),
        'name': p.get('name'), 'cluster': host.get('cluster'), 'host': host.get('name'),
        'host_serial': host.get('serial'), 'vcpus': p.get('config.hardware.numCPU'),
        'memory_mb': p.get('config.hardware.memoryMB'),
        'status': 'active' if power == 'poweredOn' else 'offline', 'platform': p.get('config.guestFullName') or '',
        'disks': disks, 'nics': nics, 'kind': 'vmware', 'source': src,
    }
