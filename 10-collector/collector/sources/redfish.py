"""Redfish (Dell iDRAC 8/9, HPE iLO 4/5/6, Lenovo XCC, và BMC chuẩn khác) — CHỈ ĐỌC.

Mỗi BMC: đúng 1 phiên (POST SessionService/Sessions), đọc tuần tự có giãn cách, luôn DELETE đúng phiên của mình.
Không gọi Actions (power/reset), không đọc LogServices, không xuất TSR / AHS (bị chặn ở ReadOnlySession).
Kết quả: danh sách "server" chuẩn hoá (xem collect()).
"""
import ipaddress
import logging

from ..safety import AuthError, ReadOnlySession, SourceError

log = logging.getLogger('collector.redfish')

SESSIONS = '/redfish/v1/SessionService/Sessions'
MAX_MEMBERS = 64             # giới hạn phần tử mỗi collection (tránh đọc quá nhiều trên BMC yếu)


def vendor_of(text):
    t = (text or '').lower()
    if 'dell' in t:
        return 'Dell'
    if 'hpe' in t or 'hewlett' in t or t.startswith('hp'):
        return 'HPE'
    if 'lenovo' in t or 'ibm' in t:
        return 'Lenovo'
    return (text or '').strip() or None


class RedfishClient:
    def __init__(self, target, breaker, username, password):
        self.t = target
        scheme = target.get('scheme', 'https')
        port = f":{target['port']}" if target.get('port') else ''
        self.http = ReadOnlySession(f"{scheme}://{target['address']}{port}", breaker,
                                    verify=target.get('verify_tls', True), timeout=target.get('timeout', 20),
                                    delay=target.get('delay', 0.5), name=f"redfish:{target['address']}")
        self.username, self.password = username, password
        self.session_uri = None

    # ---------------------------------------------------------------- phiên
    def login(self):
        self.http.allow('POST', SESSIONS)
        r = self.http.request('POST', SESSIONS, json={'UserName': self.username, 'Password': self.password})
        if r.status_code in (200, 201) and r.headers.get('X-Auth-Token'):
            self.http.s.headers['X-Auth-Token'] = r.headers['X-Auth-Token']
            loc = r.headers.get('Location') or (r.json() if r.content else {}).get('@odata.id')
            if loc:
                self.session_uri = self.http._path(loc)
                self.http.allow('DELETE', self.session_uri)      # chỉ được xoá đúng phiên của mình
            return
        if r.status_code in (404, 405, 501):
            # BMC cũ không có SessionService -> Basic auth (vẫn chỉ đọc)
            log.info('%s: không hỗ trợ session, dùng Basic auth', self.http.name)
            self.http.s.auth = (self.username, self.password)
            return
        raise SourceError(f'{self.http.name}: đăng nhập lỗi HTTP {r.status_code}')

    def logout(self):
        try:
            if self.session_uri:
                self.http.request('DELETE', self.session_uri)
        except Exception as exc:                     # không để lỗi logout che lỗi chính
            log.warning('%s: logout lỗi: %s', self.http.name, exc)
        finally:
            self.http.close()

    # ---------------------------------------------------------------- tiện ích
    def get(self, path, ok404=True):
        return self.http.get_json(path, ok404=ok404) or {}

    def members(self, path):
        coll = self.get(path) if isinstance(path, str) else {}
        out = []
        for m in (coll.get('Members') or [])[:MAX_MEMBERS]:
            uri = m.get('@odata.id')
            if uri:
                out.append(self.get(uri))
        return out

    @staticmethod
    def link(obj, key):
        v = obj.get(key)
        return v.get('@odata.id') if isinstance(v, dict) else None

    # ---------------------------------------------------------------- thu thập
    def collect(self):
        root = self.get('/redfish/v1/', ok404=False)
        self.login()
        try:
            servers = []
            systems = self.members(self.link(root, 'Systems') or '/redfish/v1/Systems')
            chassis_list = self.members(self.link(root, 'Chassis') or '/redfish/v1/Chassis')
            managers = self.members(self.link(root, 'Managers') or '/redfish/v1/Managers')
            bmc_ip = self._bmc_ip(managers)
            for sysobj in systems:
                servers.append(self._server(root, sysobj, chassis_list, managers, bmc_ip))
            return servers
        finally:
            self.logout()

    def _server(self, root, s, chassis_list, managers, bmc_ip):
        vendor = vendor_of(s.get('Manufacturer') or root.get('Vendor') or root.get('Oem') and next(iter(root['Oem'])))
        serial = (s.get('SerialNumber') or '').strip()
        if vendor == 'Dell' and s.get('SKU'):
            serial = s['SKU'].strip()                  # Dell: Service Tag nằm ở SKU
        model = (s.get('Model') or '').strip()
        chassis = self._chassis_of(s, chassis_list)
        if vendor == 'Lenovo' and chassis.get('Model') and not model.lower().startswith('think'):
            model = chassis['Model']                   # XCC: Model của System có thể là machine type
        mem = (s.get('MemorySummary') or {}).get('TotalSystemMemoryGiB')
        srv = {
            'serial': serial, 'manufacturer': vendor, 'model': model, 'part_number': s.get('PartNumber') or '',
            'name': (s.get('HostName') or '').strip() or None, 'power': s.get('PowerState'),
            'bmc_address': self.t['address'], 'bmc_ip': bmc_ip,
            'memory_gib': mem, 'cpus': self._cpus(s), 'disks': self._disks(s), 'nics': self._nics(s),
            'psus': self._psus(chassis), 'chassis_type': chassis.get('ChassisType'),
            'slot': self._slot(chassis), 'enclosure_serial': None,
            'firmware': {'bios': s.get('BiosVersion') or '',
                         'bmc': (managers[0].get('FirmwareVersion') if managers else '') or ''},
            'source': f"redfish:{self.t['address']}", 'target': self.t,
        }
        return srv

    def _chassis_of(self, s, chassis_list):
        links = (s.get('Links') or {}).get('Chassis') or []
        uris = {c.get('@odata.id') for c in links}
        for c in chassis_list:
            if c.get('@odata.id') in uris:
                return c
        return chassis_list[0] if chassis_list else {}

    @staticmethod
    def _slot(chassis):
        loc = (chassis.get('Location') or {}).get('PartLocation') or {}
        val = loc.get('LocationOrdinalValue') or loc.get('ServiceLabel')
        return str(val) if val not in (None, '') else None

    def _cpus(self, s):
        out = []
        for p in self.members(self.link(s, 'Processors')):
            if p.get('ProcessorType', 'CPU') != 'CPU' or (p.get('Status') or {}).get('State') == 'Absent':
                continue
            out.append({'name': p.get('Socket') or p.get('Id') or 'CPU', 'model': (p.get('Model') or '').strip(),
                        'cores': p.get('TotalCores'), 'serial': (p.get('SerialNumber') or '').strip()})
        if not out and (s.get('ProcessorSummary') or {}).get('Count'):
            ps = s['ProcessorSummary']
            out = [{'name': f'CPU{i + 1}', 'model': ps.get('Model') or '', 'cores': None, 'serial': ''}
                   for i in range(int(ps['Count']))]
        return out

    def _disks(self, s):
        out = []
        for st in self.members(self.link(s, 'Storage')):
            for d in (st.get('Drives') or [])[:MAX_MEMBERS]:
                dr = self.get(d.get('@odata.id'))
                if not dr or (dr.get('Status') or {}).get('State') == 'Absent':
                    continue
                cap = dr.get('CapacityBytes')
                out.append({'name': dr.get('Name') or dr.get('Id'), 'model': (dr.get('Model') or '').strip(),
                            'serial': (dr.get('SerialNumber') or '').strip(),
                            'size_gb': round(cap / 1e9) if cap else None, 'media': dr.get('MediaType') or ''})
        if not out:                                      # BMC cũ: SimpleStorage
            for st in self.members(self.link(s, 'SimpleStorage')):
                for dr in st.get('Devices') or []:
                    cap = dr.get('CapacityBytes')
                    out.append({'name': dr.get('Name'), 'model': (dr.get('Model') or '').strip(), 'serial': '',
                                'size_gb': round(cap / 1e9) if cap else None, 'media': ''})
        return out

    def _nics(self, s):
        nics = []
        for e in self.members(self.link(s, 'EthernetInterfaces')):
            mac = (e.get('PermanentMACAddress') or e.get('MACAddress') or '').upper()
            if not mac or mac == '00:00:00:00:00:00':
                continue
            nics.append({'name': e.get('Id') or e.get('Name'), 'label': e.get('Name') or '', 'mac': mac,
                         'speed_mbps': e.get('SpeedMbps'), 'link': e.get('LinkStatus'), 'lldp': None})
        lldp = self._lldp_dell(s) or {}
        for n in nics:
            n['lldp'] = lldp.get(n['name'])
        return nics

    def _lldp_dell(self, s):
        """Dell iDRAC 9: DellSwitchConnections (FQDD NIC -> MAC/ID switch + cổng). Máy khác: bỏ qua."""
        sid = s.get('Id') or 'System.Embedded.1'
        data = self.http.get_json(f'/redfish/v1/Systems/{sid}/NetworkPorts/Oem/Dell/DellSwitchConnections',
                                  ok404=True)
        out = {}
        for m in (data or {}).get('Members') or []:
            fqdd = m.get('FQDD') or m.get('Id')
            sw, port = m.get('SwitchConnectionID'), m.get('SwitchPortConnectionID')
            if fqdd and sw and sw not in ('No Link', 'Not Available'):
                out[fqdd] = {'switch': sw, 'port': port or ''}
        return out

    def _psus(self, chassis):
        out = []
        power = self.get(self.link(chassis, 'Power')) if self.link(chassis, 'Power') else {}
        for p in power.get('PowerSupplies') or []:
            if (p.get('Status') or {}).get('State') == 'Absent':
                continue
            out.append({'name': p.get('Name') or f"PSU{p.get('MemberId', '')}", 'model': (p.get('Model') or '').strip(),
                        'serial': (p.get('SerialNumber') or '').strip(), 'watts': p.get('PowerCapacityWatts')})
        if not out and self.link(chassis, 'PowerSubsystem'):
            sub = self.get(self.link(chassis, 'PowerSubsystem'))
            for p in self.members(self.link(sub, 'PowerSupplies')):
                if (p.get('Status') or {}).get('State') == 'Absent':
                    continue
                out.append({'name': p.get('Name') or p.get('Id'), 'model': (p.get('Model') or '').strip(),
                            'serial': (p.get('SerialNumber') or '').strip(),
                            'watts': p.get('PowerCapacityWatts')})
        return out

    def _bmc_ip(self, managers):
        for m in managers[:1]:
            for e in self.members(self.link(m, 'EthernetInterfaces')):
                for a in e.get('IPv4Addresses') or []:
                    addr, mask = a.get('Address'), a.get('SubnetMask') or '255.255.255.255'
                    if addr and addr != '0.0.0.0':
                        try:
                            return str(ipaddress.IPv4Interface(f'{addr}/{mask}'))
                        except ValueError:
                            pass
        try:
            return f"{ipaddress.ip_address(self.t['address'])}/32"
        except ValueError:
            return None


def collect(target, breaker, secret):
    """target: một mục trong sources.redfish.targets. Trả về list server."""
    user = target.get('username') or secret(target, 'username')
    client = RedfishClient(target, breaker, user, secret(target, 'password'))
    try:
        return client.collect()
    except AuthError:
        raise
    except SourceError:
        raise
    except Exception as exc:
        raise SourceError(f"redfish:{target['address']}: {type(exc).__name__}: {exc}") from None
