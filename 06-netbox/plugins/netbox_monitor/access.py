"""Kiểm tra CHẮC CHẮN máy hỗ trợ cách kết nối nào - không đoán theo cổng mở, không cần / không gửi credential.

Mỗi phép thử bắt tay đúng giao thức và chỉ tính là "có" khi câu trả lời đúng định dạng của dịch vụ đó (cổng bị
proxy / antivirus chặn bắt trả lời thay sẽ không qua được):
  ssh      : banner "SSH-2.0-..." (cổng 22)
  snmp     : SNMPv3 engine discovery (UDP 161) - agent nào bật SNMP cũng trả "report" kèm engineID (lộ hãng),
             không cần community / user. Không trả lời = chưa chắc tắt (agent chỉ v1/v2c có thể im lặng)
  redfish  : GET https://ip/redfish/v1/ (service root, theo chuẩn không cần đăng nhập) -> BMC iDRAC / iLO / XCC...
  ipmi     : RMCP/ASF presence ping (UDP 623) -> BMC có IPMI over LAN
  vmware   : SOAP RetrieveServiceContent (không cần đăng nhập) -> ESXi / vCenter + phiên bản
  proxmox  : https://ip:8006/api2/json/version -> header "pve-api-daemon" (401 vì chưa có token vẫn là có)
  winrm    : POST http://ip:5985/wsman -> Microsoft-HTTPAPI / 401 Negotiate (Windows / Hyper-V)
Nhận dạng máy (khi không có dịch vụ quản trị nào - vd. máy trạm sau firewall):
  netbios  : NBSTAT (UDP 137) -> tên máy Windows, workgroup/domain, MAC
  mdns     : truy vấn PTR unicast (UDP 5353) -> tên .local (Apple, Linux avahi, máy in, điện thoại)
  web      : GET http(s)://ip/ -> header Server + <title> (máy in, camera, switch, UPS... có giao diện web)
  rdp      : X.224 Connection Request (TCP 3389) -> Remote Desktop
  smb      : TCP 445 mở -> chia sẻ file Windows / Samba
Trạng thái cổng (_ssh_port / _snmp_port): open / closed (máy từ chối = chắc chắn không chạy) / filtered (im lặng:
firewall chặn hoặc máy bỏ gói - KHÔNG kết luận được dịch vụ có chạy hay không).
Không có bước nào đăng nhập hay gửi mật khẩu; HTTPS không kiểm chứng chứng chỉ (BMC / hypervisor tự ký) - an toàn
vì không gửi gì bí mật. Không đi qua proxy HTTP của môi trường.
"""
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .snmpinv import ENTERPRISE

TIMEOUT = 3
METHODS = ('ssh', 'snmp', 'redfish', 'ipmi', 'vmware', 'proxmox', 'winrm', 'netbios', 'mdns', 'web', 'rdp', 'smb')
MANAGEMENT = ('ssh', 'snmp', 'redfish', 'ipmi', 'vmware', 'proxmox', 'winrm')   # đọc được dữ liệu khi có credential
LABELS = {'ssh': 'SSH', 'snmp': 'SNMP', 'redfish': 'Redfish (BMC)', 'ipmi': 'IPMI (BMC)', 'vmware': 'VMware API',
          'proxmox': 'Proxmox API', 'winrm': 'WinRM', 'netbios': 'NetBIOS', 'mdns': 'mDNS', 'web': 'Web',
          'rdp': 'RDP', 'smb': 'SMB'}

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=_CTX))


def _http(url, data=None, headers=None, timeout=TIMEOUT, limit=65536):
    """-> (status, headers, body) hoặc None khi không kết nối được. Lỗi HTTP (401/404...) vẫn là câu trả lời."""
    req = urllib.request.Request(url, data=data, headers=dict({'User-Agent': 'netbox-monitor-scan'}, **(headers or {})),
                                 method='POST' if data is not None else 'GET')
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, r.headers, r.read(limit)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except Exception:
            body = b''
        return e.code, e.headers, body
    except (OSError, ValueError, ssl.SSLError):
        return None


def _server(r):
    return ' '.join(r[1].get_all('Server') or []) if r and r[1] else ''


# ----------------------------------------------------------------------------- từng giao thức
def ssh(ip, port=22, timeout=TIMEOUT):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            line = s.recv(256).decode('ascii', 'replace').strip().splitlines()
    except OSError:
        return None
    return {'detail': line[0][:80]} if line and line[0].startswith('SSH-') else None


def redfish(ip, port=443, scheme='https', timeout=TIMEOUT):
    r = _http(f'{scheme}://{ip}:{port}/redfish/v1/', headers={'Accept': 'application/json'}, timeout=timeout)
    if not r or r[0] != 200:
        return None
    try:
        root = json.loads(r[2])
    except ValueError:
        return None
    if not isinstance(root, dict) or 'RedfishVersion' not in root:
        return None
    oem = ' '.join((root.get('Oem') or {}).keys())
    vendor = root.get('Vendor') or next((v for k, v in (('Dell', 'Dell'), ('Hpe', 'HPE'), ('Hp', 'HPE'),
                                                         ('Lenovo', 'Lenovo'), ('Supermicro', 'Supermicro'))
                                         if re.search(rf'\b{k}\b', oem)), '')
    product = root.get('Product') or ''
    return {'detail': ' '.join(x for x in (vendor, product, f"Redfish {root['RedfishVersion']}") if x),
            'vendor': vendor}


IPMI_PING = bytes.fromhex('0600ff06' '000011be' '80' '00' '00' '00')    # RMCP + ASF presence ping (IANA 4542)


def ipmi(ip, port=623, timeout=2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(IPMI_PING, (ip, port))
        data = s.recv(512)
    except OSError:
        return None
    finally:
        s.close()
    # pong: RMCP class 06 (ASF), message type 0x40
    if len(data) >= 9 and data[0] == 0x06 and data[3] == 0x06 and data[8] == 0x40:
        ipmi_ok = len(data) >= 21 and bool(data[20] & 0x80)        # Supported Entities bit 7 = IPMI
        return {'detail': 'IPMI over LAN' if ipmi_ok else 'ASF/RMCP'}
    return None


VIM_BODY = ('<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:vim25">'
            '<soapenv:Body><urn:RetrieveServiceContent><urn:_this type="ServiceInstance">ServiceInstance</urn:_this>'
            '</urn:RetrieveServiceContent></soapenv:Body></soapenv:Envelope>').encode()


def vmware(ip, port=443, scheme='https', timeout=TIMEOUT):
    r = _http(f'{scheme}://{ip}:{port}/sdk', data=VIM_BODY, timeout=timeout,
              headers={'Content-Type': 'text/xml; charset=utf-8', 'SOAPAction': 'urn:vim25/6.0'})
    if not r:
        return None
    m = re.search(rb'<fullName>([^<]{1,120})</fullName>', r[2])
    if not m:
        return None
    full = m.group(1).decode('utf-8', 'replace')
    kind = 'vcenter' if re.search(r'vCenter', full, re.I) else 'esxi'
    return {'detail': full, 'kind': kind}


def proxmox(ip, port=8006, scheme='https', timeout=TIMEOUT):
    r = _http(f'{scheme}://{ip}:{port}/api2/json/version', timeout=timeout)
    if not r:
        return None
    if 'pve-api-daemon' in _server(r):
        return {'detail': 'API trả lời (cần token để đọc)' if r[0] == 401 else 'API trả lời'}
    return None


def winrm(ip, port=5985, scheme='http', timeout=TIMEOUT):
    r = _http(f'{scheme}://{ip}:{port}/wsman', data=b'', timeout=timeout,
              headers={'Content-Type': 'application/soap+xml;charset=UTF-8'})
    if not r or not r[1]:
        return None
    auth = ' '.join(r[1].get_all('WWW-Authenticate') or [])
    if 'Microsoft-HTTPAPI' in _server(r) or (r[0] == 401 and re.search(r'Negotiate|Kerberos', auth)):
        return {'detail': 'WS-Management (Windows)'}
    return None


# ----------------------------------------------------------------------------- SNMPv3 engine discovery (BER tối giản)
def _tlv(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else (b'\x81' + bytes([n]) if n < 256 else b'\x82' + n.to_bytes(2, 'big'))
    return bytes([tag]) + ln + body


def _int(v):
    return _tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big', signed=True))


def _oct(b=b''):
    return _tlv(0x04, b)


def snmpv3_probe(msg_id=0x4A69):
    usm = _tlv(0x30, _oct() + _int(0) + _int(0) + _oct() + _oct() + _oct())
    pdu = _tlv(0xA0, _int(msg_id & 0x7FFF) + _int(0) + _int(0) + _tlv(0x30, b''))
    return _tlv(0x30, _int(3) + _tlv(0x30, _int(msg_id) + _int(65507) + _oct(b'\x04') + _int(3)) + _oct(usm) +
                _tlv(0x30, _oct() + _oct() + pdu))


def _parse(buf, i=0):
    """BER -> (tag, value_bytes, next_index)."""
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[i:i + k], 'big')
        i += k
    return tag, buf[i:i + ln], i + ln


def _children(body):
    out, i = [], 0
    while i < len(body):
        tag, val, i = _parse(body, i)
        out.append((tag, val))
    return out


def engine_vendor(engine_id):
    if len(engine_id) >= 4 and engine_id[0] & 0x80:
        ent = int.from_bytes(engine_id[:4], 'big') & 0x7FFFFFFF
        return ent, ENTERPRISE.get(ent)
    return None, None


def parse_snmpv3_report(data):
    """-> engineID (bytes) nếu là bản tin SNMPv3 hợp lệ, None nếu không."""
    try:
        tag, body, _ = _parse(data)
        parts = _children(body) if tag == 0x30 else []
        if len(parts) < 3 or parts[0] != (0x02, b'\x03') or parts[2][0] != 0x04:
            return None
        usm = _children(_parse(parts[2][1])[1])
        return usm[0][1] if usm and usm[0][0] == 0x04 else None
    except (IndexError, ValueError):
        return None


def snmp(ip, port=161, timeout=2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(snmpv3_probe(), (ip, port))
        data = s.recv(2048)
    except OSError:
        return None
    finally:
        s.close()
    eid = parse_snmpv3_report(data)
    if eid is None:
        return None
    ent, vendor = engine_vendor(eid)
    if vendor:
        detail = f'agent SNMPv3 · {vendor}'
    elif ent in (8072, 2021):
        detail = 'agent SNMPv3 · net-snmp (Linux / Unix)'
    else:
        detail = f'agent SNMPv3 · enterprise {ent}' if ent else 'agent SNMPv3'
    return {'detail': detail, 'vendor': vendor or ''}


# ----------------------------------------------------------------------------- nhận dạng máy
def tcp_state(ip, port, timeout=TIMEOUT):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return 'open'
    except ConnectionRefusedError:
        return 'closed'
    except OSError:
        return 'filtered'
    finally:
        s.close()


def udp_state(ip, port, payload, timeout=2):
    """UDP: có trả lời -> open; ICMP port unreachable -> closed (chắc chắn không chạy); im lặng -> filtered."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.send(payload)
        s.recv(2048)
        return 'open'
    except ConnectionRefusedError:
        return 'closed'
    except OSError:
        return 'filtered'
    finally:
        s.close()


NBSTAT = bytes.fromhex('a1b2' '0000' '0001' '0000' '0000' '0000' '20' + '434b' + '41' * 30 + '00' '0021' '0001')


def parse_nbstat(d):
    """-> {'name', 'group', 'mac', 'names'} từ bản trả lời NBSTAT, None nếu không đúng định dạng."""
    if len(d) < 57 or d[2] & 0x80 == 0:
        return None
    n, i, names = d[56], 57, []
    for _ in range(n):
        if i + 18 > len(d):
            return None
        raw, suffix, flags = d[i:i + 15], d[i + 15], int.from_bytes(d[i + 16:i + 18], 'big')
        names.append((raw.decode('ascii', 'replace').strip(), suffix, bool(flags & 0x8000)))
        i += 18
    mac = d[i:i + 6]
    name = next((nm for nm, sfx, grp in names if sfx == 0x00 and not grp), '') or \
        next((nm for nm, sfx, grp in names if not grp and nm.isprintable()), '')
    group = next((nm for nm, sfx, grp in names if sfx == 0x00 and grp), '')
    mac_txt = ':'.join(f'{b:02X}' for b in mac) if len(mac) == 6 and any(mac) else ''
    return {'name': name, 'group': group, 'mac': mac_txt} if name else None


def netbios(ip, port=137, timeout=2, tries=2):
    info = None
    for _ in range(tries):                 # UDP có thể mất gói -> thử lại một lần
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(NBSTAT, (ip, port))
            info = parse_nbstat(s.recv(2048))
        except OSError:
            info = None
        finally:
            s.close()
        if info:
            break
    if not info:
        return None
    info['detail'] = ' · '.join(x for x in (info['name'], info['group'] and f"nhóm {info['group']}",
                                            info['mac'] and f"MAC {info['mac']}") if x)
    return info


def _dns_name(buf, i, depth=0):
    labels = []
    while i < len(buf) and depth < 20:
        n = buf[i]
        if n == 0:
            return '.'.join(labels), i + 1
        if n & 0xC0 == 0xC0:
            name, _ = _dns_name(buf, ((n & 0x3F) << 8) | buf[i + 1], depth + 1)
            return '.'.join(labels + [name] if name else labels), i + 2
        labels.append(buf[i + 1:i + 1 + n].decode('utf-8', 'replace'))
        i += 1 + n
    raise ValueError('bad name')


def mdns_query(ip):
    rev = '.'.join(reversed(ip.split('.'))) + '.in-addr.arpa'
    q = b''.join(bytes([len(x)]) + x.encode() for x in rev.split('.')) + b'\x00'
    return bytes.fromhex('000000000001000000000000') + q + bytes.fromhex('000c8001')   # PTR, IN + bit QU


def parse_mdns(d):
    try:
        qd, an = int.from_bytes(d[4:6], 'big'), int.from_bytes(d[6:8], 'big')
        i = 12
        for _ in range(qd):
            _, i = _dns_name(d, i)
            i += 4
        for _ in range(an):
            _, i = _dns_name(d, i)
            rtype, rdlen = int.from_bytes(d[i:i + 2], 'big'), int.from_bytes(d[i + 8:i + 10], 'big')
            i += 10
            if rtype == 12:
                return _dns_name(d, i)[0].rstrip('.')
            i += rdlen
    except (IndexError, ValueError):
        return None
    return None


def mdns(ip, port=5353, timeout=2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(mdns_query(ip), (ip, port))
        name = parse_mdns(s.recv(4096))
    except OSError:
        return None
    finally:
        s.close()
    return {'detail': name, 'name': name} if name else None


def web(ip, timeout=TIMEOUT):
    for url in (f'http://{ip}/', f'https://{ip}/'):
        r = _http(url, timeout=timeout, limit=32768)
        if not r:
            continue
        m = re.search(rb'<title[^>]*>\s*([^<]{1,100}?)\s*</title>', r[2], re.I)
        title = re.sub(r'\s+', ' ', m.group(1).decode('utf-8', 'replace')) if m else ''
        server = _server(r)
        if title or server:
            return {'detail': ' · '.join(x for x in (title and f'"{title}"', server and f'Server {server[:40]}',
                                                     url.split(':')[0].upper()) if x)}
        return {'detail': f'HTTP {r[0]}'}
    return None


X224_CR = bytes.fromhex('030000130ee000000000000100080003000000')     # TPKT + X.224 CR + RDP_NEG_REQ


def rdp(ip, port=3389, timeout=TIMEOUT):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(X224_CR)
            d = s.recv(64)
    except OSError:
        return None
    return {'detail': 'Remote Desktop'} if len(d) >= 6 and d[0] == 0x03 and d[5] == 0xD0 else None


def smb(ip, timeout=TIMEOUT):
    return {'detail': 'chia sẻ file (445)'} if tcp_state(ip, 445, timeout) == 'open' else None


CHECKS = {'ssh': ssh, 'snmp': snmp, 'redfish': redfish, 'ipmi': ipmi, 'vmware': vmware, 'proxmox': proxmox,
          'winrm': winrm, 'netbios': netbios, 'mdns': mdns, 'web': web, 'rdp': rdp, 'smb': smb,
          '_ssh_port': lambda ip: tcp_state(ip, 22),
          '_snmp_port': lambda ip: udp_state(ip, 161, snmpv3_probe())}


def _safe(fn, ip):
    try:
        return fn(ip)
    except Exception:                     # một phép thử lỗi không làm hỏng cả máy
        return None


def check(ip, methods=tuple(CHECKS)):
    """-> {method: {'detail': ...} | None, '_ssh_port'/'_snmp_port': trạng thái}. Các phép thử của một IP chạy song
    song (máy chặn hết ~3 s thay vì ~30 s)."""
    with ThreadPoolExecutor(max_workers=len(methods)) as pool:
        return dict(zip(methods, pool.map(lambda m: _safe(CHECKS[m], ip), methods)))


def next_steps(acc, login):
    """Gợi ý bước tiếp theo theo kết quả ĐO được. login: {'ssh': tên cred | lỗi, 'snmp': tên cred | None}."""
    tips = []
    if acc.get('ssh') and not login.get('ssh_ok'):
        tips.append('SSH mở nhưng chưa đăng nhập được -> thêm SSH credential (key) cho máy này')
    if acc.get('snmp') and not login.get('snmp_ok'):
        tips.append('Có agent SNMP nhưng credential hiện có không đọc được -> thêm SNMP credential đúng')
    if acc.get('proxmox'):
        tips.append('Proxmox API có sẵn -> xin token PVEAuditor (chỉ đọc) để lấy cụm + VM không cần SSH')
    if acc.get('vmware'):
        tips.append(f"{acc['vmware']['detail']} -> user read-only để lấy cụm + VM")
    if acc.get('redfish') or acc.get('ipmi'):
        tips.append('BMC trả lời -> user read-only trên BMC để lấy model / serial / NIC (Dell: cả cổng switch)')
    if acc.get('winrm'):
        tips.append('WinRM có sẵn (Windows / Hyper-V)')
    if not any(acc.get(m) for m in MANAGEMENT):
        if acc.get('_ssh_port') == 'filtered' and acc.get('_snmp_port') == 'filtered':
            tips.append('mọi cổng quản trị bị chặn (firewall giữa NetBox và máy này) -> mở SSH/SNMP từ NetBox, hoặc '
                        'lấy cổng switch / MAC qua switch mà máy cắm vào')
        else:
            tips.append('máy không chạy dịch vụ quản trị nào -> thông tin cổng switch / MAC lấy qua switch mà máy '
                        'cắm vào')
    return tips


# trang web của chính thiết bị cho biết là máy in (Brother, Ricoh "Web Image Monitor", HP, Canon, Epson...)
PRINTER_RE = re.compile(r'Brother|Web Image Monitor|RICOH|LaserJet|OfficeJet|DeskJet|Canon|EPSON|Kyocera|'
                        r'Xerox|Lexmark|Konica|bizhub|Sharp|Printer|JetDirect|CUPS', re.I)


def identity(acc):
    """Tên + loại máy suy từ phép thử (đo được, không đoán theo dải IP)."""
    name = ((acc.get('netbios') or {}).get('name') or (acc.get('mdns') or {}).get('name', '').split('.')[0])
    if acc.get('vmware'):
        kind = acc['vmware']['detail']
    elif acc.get('proxmox'):
        kind = 'Proxmox VE'
    elif acc.get('redfish') or acc.get('ipmi'):
        kind = 'BMC máy chủ'
    elif PRINTER_RE.search((acc.get('web') or {}).get('detail', '')):
        kind = 'Printer'
    elif acc.get('rdp') or acc.get('winrm') or (acc.get('netbios') and acc.get('smb')):
        kind = 'Windows'
    elif acc.get('mdns'):
        kind = 'thiết bị mDNS (Apple / Linux / máy in / điện thoại)'
    else:
        kind = ''
    return name, kind
