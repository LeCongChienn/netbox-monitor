"""Hàm thăm dò mạng dùng chung: ping ICMP (không cần root), TCP, SNMP v2c/v3, và "Thử kết nối" khi onboard host."""
import asyncio
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor

TCP_TIMEOUT = 3
ICMP_COUNT, ICMP_TIMEOUT = 3, 1.0

try:
    from pysnmp.hlapi.v3arch import asyncio as _snmp
    HAS_SNMP = True
except ImportError:      # image chưa cài pysnmp (local_requirements.txt)
    _snmp = None
    HAS_SNMP = False


# ------------------------------------------------------------------ TCP / ICMP
def tcp_rtt(ip, port, timeout=TCP_TIMEOUT):
    """Thời gian mở kết nối TCP (ms), None nếu không kết nối được."""
    t0 = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return (time.monotonic() - t0) * 1000
    except OSError:
        return None


def _icmp_checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def icmp_ping(ip, count=ICMP_COUNT, timeout=ICMP_TIMEOUT):
    """Ping không cần root (socket ICMP kiểu DGRAM, cần net.ipv4.ping_group_range - Docker bật sẵn).
    Trả về {"ok": 1/0, "loss": %, "rtt": ms} hoặc None nếu hệ thống không cho phép."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        return None
    rtts = []
    try:
        for seq in range(1, count + 1):
            payload = b"netbox-monitor"
            hdr = struct.pack("!BBHHH", 8, 0, 0, 0, seq)
            pkt = struct.pack("!BBHHH", 8, 0, _icmp_checksum(hdr + payload), 0, seq) + payload
            t0 = time.monotonic()
            try:
                sock.sendto(pkt, (ip, 0))
                while True:
                    left = timeout - (time.monotonic() - t0)
                    if left <= 0:
                        raise socket.timeout
                    sock.settimeout(left)
                    data, _ = sock.recvfrom(1024)
                    if len(data) >= 8 and data[0] == 0 and struct.unpack("!H", data[6:8])[0] == seq:
                        rtts.append((time.monotonic() - t0) * 1000)
                        break
            except (socket.timeout, OSError):
                continue
    finally:
        sock.close()
    loss = round((count - len(rtts)) * 100 / count)
    return {"ok": 1 if rtts else 0, "loss": loss, "rtt": sum(rtts) / len(rtts) if rtts else None}


def is_ip(text):
    try:
        socket.inet_aton(text)
        return text.count(".") == 3
    except OSError:
        return False


# ------------------------------------------------------------------ SNMP
def snmp_auth(spec):
    """spec (SnmpCredential.as_spec() hoặc mặc định) -> đối tượng xác thực của pysnmp (v2c hoặc v3 USM)."""
    spec = spec or {}
    if str(spec.get('version')) != '3':
        return _snmp.CommunityData(spec.get('community') or 'public', mpModel=1)
    auth = {'MD5': _snmp.usmHMACMD5AuthProtocol, 'SHA': _snmp.usmHMACSHAAuthProtocol,
            'SHA224': _snmp.usmHMAC128SHA224AuthProtocol, 'SHA256': _snmp.usmHMAC192SHA256AuthProtocol,
            'SHA384': _snmp.usmHMAC256SHA384AuthProtocol, 'SHA512': _snmp.usmHMAC384SHA512AuthProtocol}
    priv = {'DES': _snmp.usmDESPrivProtocol, '3DES': _snmp.usm3DESEDEPrivProtocol, 'AES': _snmp.usmAesCfb128Protocol,
            'AES192': _snmp.usmAesCfb192Protocol, 'AES256': _snmp.usmAesCfb256Protocol}
    level = spec.get('level') or 'authPriv'
    kw = {}
    if level in ('authNoPriv', 'authPriv'):
        kw.update(authKey=spec.get('auth_key'), authProtocol=auth.get(spec.get('auth_proto'), _snmp.usmHMACSHAAuthProtocol))
    if level == 'authPriv':
        kw.update(privKey=spec.get('priv_key'), privProtocol=priv.get(spec.get('priv_proto'), _snmp.usmAesCfb128Protocol))
    return _snmp.UsmUserData(spec.get('user') or '', **kw)


async def snmp_target(ip, spec):
    spec = spec or {}
    return await _snmp.UdpTransportTarget.create((ip, int(spec.get('port') or 161)),
                                                 timeout=spec.get('timeout') or 2, retries=spec.get('retries', 1))


SYS_OIDS = {'sysDescr': '1.3.6.1.2.1.1.1.0', 'sysObjectID': '1.3.6.1.2.1.1.2.0', 'sysUpTime': '1.3.6.1.2.1.1.3.0',
            'sysName': '1.3.6.1.2.1.1.5.0', 'sysLocation': '1.3.6.1.2.1.1.6.0'}


async def snmp_system(ip, spec):
    """Đọc nhóm system. Trả về (dict, lỗi)."""
    if not HAS_SNMP:
        return None, 'pysnmp is not installed'
    engine = _snmp.SnmpEngine()
    try:
        target = await snmp_target(ip, spec)
        err, status, _, binds = await _snmp.get_cmd(
            engine, snmp_auth(spec), target, _snmp.ContextData(),
            *[_snmp.ObjectType(_snmp.ObjectIdentity(o)) for o in SYS_OIDS.values()], lookupMib=False)
        if err:
            return None, str(err)
        if status:
            return None, status.prettyPrint()
        rev = {v: k for k, v in SYS_OIDS.items()}
        out = {}
        for n, v in binds:
            if v.__class__.__name__ in ('NoSuchObject', 'NoSuchInstance', 'EndOfMibView'):
                continue
            out[rev.get(str(n), str(n))] = v.prettyPrint()
        return out, None
    except Exception as exc:
        return None, str(exc)
    finally:
        engine.close_dispatcher()


# ------------------------------------------------------------------ Thử kết nối (onboarding)
def _test_ssh(ip, cfg):
    """SSH thử: không lưu host key (chỉ HealthCheck lưu), khoá đã lưu mà khác -> từ chối trước khi đăng nhập."""
    from . import sshprobe
    from .models import SshHostKey
    if cfg.ssh is None:
        return [('SSH', False, cfg.reason or 'No SSH credential (tag job / profile)')]
    port = int(cfg.ssh.get('port') or 22)
    stored = SshHostKey.objects.filter(address=ip, port=port).first()
    known = {'key_type': stored.key_type, 'public_key': stored.public_key} if stored else None
    r = sshprobe.poll(ip, cfg.ssh, known)
    steps = []
    hk = r.get('hostkey')
    if hk:
        if r.get('mismatch'):
            steps.append(('SSH host key', False, f"CHANGED: server sent {hk['fingerprint']}, trusted "
                                                 f"{stored.fingerprint}. Connection refused before login."))
        elif stored:
            steps.append(('SSH host key', True, f"{hk['key_type']} {hk['fingerprint']} (matches trusted key)"))
        else:
            steps.append(('SSH host key', None, f"{hk['key_type']} {hk['fingerprint']} (new: compare with "
                                                "ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub on the server; "
                                                "HealthCheck will trust it on first use)"))
    label = f"SSH {cfg.ssh.get('username')}@{ip}:{port} ({cfg.ssh_name})"
    if r['data']:
        from .inventory import summary
        d = r['data']
        steps.append((label, True, summary(d) + f" · CPU {d.get('cpu')}% · RAM {d.get('mem')}% · "
                                                f"disk {d.get('disk')}%"))
    elif not r.get('mismatch'):
        steps.append((label, False, r['error']))
    return steps


def test_host(cfg):
    """Chạy thử đúng cách HealthCheck sẽ giám sát host (cfg = mapping.HostConfig). Trả về list bước kiểm tra."""
    steps = []
    ip = cfg.address
    if cfg.method == 'docker':
        from urllib.request import urlopen
        import json
        import os
        import urllib.parse
        url = os.environ.get('MON_DOCKER_URL', 'http://docker-proxy:2375')
        try:
            with urlopen(f'{url}/containers/{urllib.parse.quote(cfg.obj.name)}/json', timeout=5) as r:
                st = json.load(r)['State']
            steps.append(('Docker API', st.get('Running'), f"Container {st.get('Status')}"
                          + (f", health {st['Health']['Status']}" if st.get('Health') else '')))
        except Exception as exc:
            steps.append(('Docker API', False, f'Cannot read container "{cfg.obj.name}": {exc}'))
        return steps
    if not ip:
        return [('Address', False, cfg.reason or 'No address to test')]
    if not is_ip(ip):
        try:
            resolved = socket.gethostbyname(ip)
            steps.append(('DNS resolution', True, f'{ip} → {resolved}'))
            ip = resolved
        except OSError as exc:
            return [('DNS resolution', False, f'Cannot resolve "{ip}": {exc}')]

    with ThreadPoolExecutor(max_workers=8) as ex:
        f_ping = ex.submit(icmp_ping, ip)
        ports = cfg.ports if cfg.method in ('tcp', 'auto') else []
        f_tcp = {p: ex.submit(tcp_rtt, ip, p) for p in ports}
        ping = f_ping.result()
        tcp = {p: f.result() for p, f in f_tcp.items()}

    if ping is None:
        steps.append(('Ping ICMP', None, 'Container is not allowed to send ICMP (ping_group_range)'))
    else:
        steps.append(('Ping ICMP', bool(ping['ok']),
                      f"loss {ping['loss']}%" + (f", {ping['rtt']:.1f} ms" if ping['rtt'] is not None else '')
                      + ('' if ping['ok'] else ' (ICMP may be filtered by a firewall; host is not necessarily down)')))
    for p, rtt in tcp.items():
        steps.append((f'TCP {p}', rtt is not None, f'{rtt:.1f} ms' if rtt is not None else 'connection failed'))
    if cfg.uses_snmp:
        sysinfo, err = asyncio.run(snmp_system(ip, cfg.snmp))
        label = f"SNMP v{cfg.snmp.get('version', '2c')} ({cfg.snmp.get('name', '')})"
        if sysinfo:
            steps.append((label, True, f"sysName {sysinfo.get('sysName', '?')} · "
                                       f"{(sysinfo.get('sysDescr') or '')[:120]}"))
        else:
            hint = ('timeout: check snmpd is running, firewall UDP ' + str(cfg.snmp.get('port', 161))
                    + ', ACL allows the NetBox IP, community / v3 user') if 'timeout' in (err or '').lower() \
                or 'No SNMP response' in (err or '') else err
            steps.append((label, False if cfg.method == 'snmp' else None,
                          hint + (' · auto will fall back to TCP' if cfg.method == 'auto' else '')))
    if cfg.uses_ssh:
        steps += _test_ssh(ip, cfg)
    if cfg.method == 'icmp' and ping is not None and not ping['ok']:
        steps.append(('Verdict', False, 'Method is "ICMP ping only" but the host does not answer ping → will be reported Down'))
    return steps
