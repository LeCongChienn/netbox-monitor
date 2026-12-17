"""Thu thập qua SSH (agentless, chỉ cần cổng SSH) cho máy Linux.

Bảo mật:
  - Host key kiểm tra TRƯỚC khi xác thực: khoá đã biết mà khác -> dừng, không gửi mật khẩu / không ký bằng khoá.
    Máy mới -> tin lần đầu (TOFU), HealthCheck lưu vào SshHostKey.
  - Chỉ chạy MỘT lệnh cố định, chỉ đọc (/proc, /sys, df, ip), không nhận tham số từ người dùng -> không injection.
    Nên dùng user riêng không có sudo; authorized_keys có thể thêm from="<IP NetBox>",no-pty,no-port-forwarding.
  - Private key dạng file đọc từ MON_SSH_KEY_DIR (mount chỉ đọc), tên file đã được kiểm tra (không có đường dẫn).

Kết quả "data" cùng định dạng với snmp_poll (uptime, cpu, mem, disk, disks, ifaces, temps, ncpu, mem_mb, disk_mb)
để HealthCheck dùng chung một nhánh xử lý; thêm "inventory" (hostname, OS, interface + MAC + IP, model, serial).
"""
import base64
import hashlib
import io
import os
import re
import socket

try:
    import paramiko
    HAS_SSH = True
except ImportError:                       # chưa rebuild image với local_requirements.txt
    paramiko = None
    HAS_SSH = False

KEY_DIR = os.environ.get('MON_SSH_KEY_DIR', '/run/secrets/monitor-ssh')
KEY_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')
MAX_OUTPUT = 512 * 1024

# Một lệnh duy nhất, chỉ đọc. Mỗi phần mở đầu bằng "@@tên".
COMMAND = r"""LC_ALL=C; export LC_ALL
echo @@uptime; cat /proc/uptime
echo @@stat1; head -1 /proc/stat; sleep 1; echo @@stat2; head -1 /proc/stat
echo @@nproc; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo
echo @@mem; grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
echo @@df; df -PTk 2>/dev/null
echo @@netdev; cat /proc/net/dev
echo @@ifs; for i in /sys/class/net/*; do n=${i##*/}; echo "$n|$(cat $i/operstate 2>/dev/null)|$(cat $i/speed 2>/dev/null)|$(cat $i/address 2>/dev/null)|$(cat $i/mtu 2>/dev/null)|$(readlink $i/device 2>/dev/null)"; done
echo @@ip; ip -o addr show 2>/dev/null
echo @@os; cat /etc/os-release 2>/dev/null
echo @@host; hostname; uname -srm
echo @@dmi; for f in sys_vendor product_name product_serial; do echo "$f|$(cat /sys/class/dmi/id/$f 2>/dev/null)"; done
echo @@temp; for z in /sys/class/thermal/thermal_zone*; do echo "$(cat $z/type 2>/dev/null)|$(cat $z/temp 2>/dev/null)"; done
echo @@end
"""
FS_SKIP = {'tmpfs', 'devtmpfs', 'squashfs', 'overlay', 'proc', 'sysfs', 'cgroup', 'cgroup2', 'efivarfs', 'nsfs',
           'fuse.lxcfs', 'ramfs', 'autofs', 'tracefs', 'debugfs', '9p', 'drvfs'}
IF_SKIP = re.compile(r'^(lo|veth.*|docker\d+|br-[0-9a-f]+|virbr\d+-nic|cali.*|flannel.*|cni\d+|tunl\d+)$')


class HostKeyMismatch(Exception):
    pass


def fingerprint(key):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')


def _load_pkey(spec):
    if spec['auth'] == 'key_file':
        name = spec.get('key_file') or ''
        if not KEY_NAME.match(name):
            raise ValueError('invalid key file name')
        path = os.path.join(KEY_DIR, name)
        with open(path, encoding='utf-8') as fh:
            text = fh.read()
    else:
        text = spec.get('private_key') or ''
    passphrase = spec.get('passphrase') or None
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase)
        except (paramiko.SSHException, ValueError):
            continue
    raise ValueError('unsupported or encrypted private key (wrong passphrase?)')


def run(address, spec, known=None):
    """Kết nối, kiểm host key, xác thực, chạy COMMAND.
    known = {'key_type':..., 'public_key': base64} hoặc None (máy mới).
    Trả về dict: ok, output, error, hostkey {key_type, public_key, fingerprint}, mismatch (fingerprint khoá lạ)."""
    res = {'ok': False, 'output': '', 'error': '', 'hostkey': None, 'mismatch': ''}
    if not HAS_SSH:
        res['error'] = 'paramiko is not installed (rebuild the image)'
        return res
    port, timeout = int(spec.get('port') or 22), int(spec.get('timeout') or 8)
    sock = transport = None
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
        transport = paramiko.Transport(sock)
        transport.banner_timeout = timeout
        transport.auth_timeout = timeout
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        fp = fingerprint(key)
        res['hostkey'] = {'key_type': key.get_name(), 'public_key': key.get_base64(), 'fingerprint': fp}
        if known and (known['key_type'] != key.get_name() or known['public_key'] != key.get_base64()):
            res['mismatch'] = fp
            raise HostKeyMismatch(f'HOST KEY CHANGED ({fp}) - possible MITM; connection refused, no credentials sent')
        if spec['auth'] == 'password':
            transport.auth_password(spec['username'], spec.get('password') or '')
        else:
            transport.auth_publickey(spec['username'], _load_pkey(spec))
        if not transport.is_authenticated():
            raise paramiko.AuthenticationException('authentication failed')
        chan = transport.open_session(timeout=timeout)
        chan.settimeout(timeout + 5)
        chan.exec_command(COMMAND)
        out = bytearray()
        while True:
            chunk = chan.recv(65536)
            if not chunk:
                break
            out += chunk
            if len(out) > MAX_OUTPUT:
                break
        res['output'] = out.decode('utf-8', 'replace')
        res['ok'] = '@@end' in res['output']
        if not res['ok']:
            res['error'] = 'incomplete output (command interrupted / restricted shell?)'
    except HostKeyMismatch as exc:
        res['error'] = str(exc)
    except paramiko.AuthenticationException:
        res['error'] = f'authentication failed for user {spec.get("username")}'
    except FileNotFoundError:
        res['error'] = f'key file {spec.get("key_file")} not found in {KEY_DIR}'
    except PermissionError:
        res['error'] = f'key file {spec.get("key_file")} not readable by NetBox (owner/mode)'
    except (socket.timeout, TimeoutError):
        res['error'] = f'timeout connecting to {address}:{port}'
    except OSError as exc:
        res['error'] = f'{address}:{port} {exc.strerror or exc}'
    except Exception as exc:                                   # paramiko.SSHException, ValueError...
        res['error'] = str(exc)[:200] or exc.__class__.__name__
    finally:
        if transport is not None:
            transport.close()
        elif sock is not None:
            sock.close()
    return res


# ---------------------------------------------------------------------------------------------- phân tích
def _sections(text):
    out, cur = {}, None
    for line in text.splitlines():
        if line.startswith('@@'):
            cur = line[2:].strip()
            out[cur] = []
        elif cur:
            out[cur].append(line)
    return out


def _int(text, default=None):
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return default


def parse(text, disk_exclude=None):
    s = _sections(text)
    d = {'uptime': None, 'cpu': None, 'mem': None, 'disk': None, 'disks': {}, 'ifaces': {}, 'temps': {}, 'fans': {},
         'ncpu': None, 'mem_mb': None, 'disk_mb': None}
    inv = {'hostname': '', 'os_id': '', 'os_name': '', 'kernel': '', 'vendor': '', 'model': '', 'serial': '',
           'interfaces': {}}
    if s.get('uptime'):
        d['uptime'] = float(s['uptime'][0].split()[0])
    try:
        a = [int(x) for x in s['stat1'][0].split()[1:]]
        b = [int(x) for x in s['stat2'][0].split()[1:]]
        idle = lambda v: v[3] + (v[4] if len(v) > 4 else 0)        # idle + iowait
        dt = sum(b) - sum(a)
        if dt > 0:
            d['cpu'] = max(0, min(100, round(100 * (1 - (idle(b) - idle(a)) / dt))))
    except (KeyError, IndexError, ValueError):
        pass
    d['ncpu'] = _int((s.get('nproc') or [''])[0])
    mem = {}
    for line in s.get('mem', []):
        k, _, v = line.partition(':')
        mem[k.strip()] = _int(v.split()[0] if v.split() else '')
    if mem.get('MemTotal'):
        d['mem_mb'] = round(mem['MemTotal'] / 1024)
        if mem.get('MemAvailable') is not None:
            d['mem'] = max(0, round((mem['MemTotal'] - mem['MemAvailable']) * 100 / mem['MemTotal']))
    sizes = {}
    for line in s.get('df', [])[1:]:
        p = line.split()
        if len(p) < 7 or p[1] in FS_SKIP:
            continue
        mount, size, used = p[6], _int(p[2], 0), _int(p[3], 0)
        if not size or (disk_exclude and disk_exclude.search(mount)):
            continue
        d['disks'][mount] = round(used * 100 / size)
        sizes[mount] = round(size / 1024)
    if d['disks']:
        d['disk'] = d['disks'].get('/', max(d['disks'].values()))
        d['disk_mb'] = sizes.get('/', max(sizes.values()))
    counters = {}
    for line in s.get('netdev', [])[2:]:
        name, _, rest = line.partition(':')
        f = rest.split()
        if len(f) >= 16:
            counters[name.strip()] = {'in': int(f[0]), 'out': int(f[8]), 'err': int(f[2]) + int(f[10])}
    for line in s.get('ifs', []):
        p = line.split('|')
        if len(p) < 6 or IF_SKIP.match(p[0]):
            continue
        name, state, speed, mac, mtu, dev = p[:6]
        status = 'up' if state == 'up' else ('down' if state in ('down', 'lowerlayerdown', 'dormant') else
                                            ('up' if state == 'unknown' and name in counters else 'down'))
        spd = _int(speed)
        c = counters.get(name, {})
        d['ifaces'][name.lower()] = {'status': status, 'speed': spd if spd and spd > 0 else None,
                                     'in': c.get('in'), 'out': c.get('out'), 'err': c.get('err')}
        inv['interfaces'][name] = {'mac': mac.upper() if re.match(r'^[0-9a-f:]{17}$', mac) and mac != '00:00:00:00:00:00'
                                   else '', 'mtu': _int(mtu), 'physical': bool(dev), 'enabled': state != 'down',
                                   'speed': spd if spd and spd > 0 else None, 'ips': []}
    for line in s.get('ip', []):
        m = re.match(r'^\d+:\s+(\S+)\s+(inet6?)\s+(\S+)(.*)$', line)
        if not m:
            continue
        name, fam, cidr, rest = m.group(1).split('@')[0], m.group(2), m.group(3), m.group(4)
        if name in inv['interfaces'] and 'scope link' not in rest and 'scope host' not in rest:
            inv['interfaces'][name]['ips'].append(cidr)
    osr = {}
    for line in s.get('os', []):
        k, _, v = line.partition('=')
        osr[k] = v.strip().strip('"')
    inv['os_id'], inv['os_name'] = osr.get('ID', ''), osr.get('PRETTY_NAME') or osr.get('NAME', '')
    host = s.get('host', [])
    inv['hostname'] = host[0].strip() if host else ''
    inv['kernel'] = host[1].strip() if len(host) > 1 else ''
    for line in s.get('dmi', []):
        k, _, v = line.partition('|')
        v = v.strip()
        if v and not re.match(r'^(To be filled|Default string|None|Not Specified|System Serial Number|0+)$', v, re.I):
            inv[{'sys_vendor': 'vendor', 'product_name': 'model', 'product_serial': 'serial'}.get(k, k)] = v
    for line in s.get('temp', []):
        name, _, val = line.partition('|')
        t = _int(val)
        if name and t and t > 0:
            d['temps'][name] = t / 1000
    d['inventory'] = inv
    return d


def host_key(address, port=22, timeout=5):
    """Chỉ lấy host key (trao đổi khoá, KHÔNG xác thực, không gửi gì bí mật) -> nhận diện máy kể cả khi đổi IP.
    Trả về {'key_type', 'public_key', 'fingerprint'} hoặc None."""
    if not HAS_SSH:
        return None
    sock = transport = None
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
        transport = paramiko.Transport(sock)
        transport.banner_timeout = timeout
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        return {'key_type': key.get_name(), 'public_key': key.get_base64(), 'fingerprint': fingerprint(key)}
    except Exception:
        return None
    finally:
        if transport is not None:
            transport.close()
        elif sock is not None:
            sock.close()


def poll(address, spec, known=None, disk_exclude=None):
    """run() + parse(): {'data': dict | None, 'error', 'hostkey', 'mismatch'}."""
    r = run(address, spec, known)
    data = None
    if r['ok']:
        try:
            data = parse(r['output'], disk_exclude)
        except Exception as exc:                 # dữ liệu lạ: báo lỗi, không làm hỏng cả lượt HealthCheck
            r['error'] = f'cannot parse output: {exc}'[:200]
    return {'data': data, 'error': r['error'], 'hostkey': r['hostkey'], 'mismatch': r['mismatch']}


def known_keys():
    """{(address, port): {'key_type', 'public_key'}} từ DB (gọi ở luồng chính trước khi chạy song song)."""
    from .models import SshHostKey
    return {(k.address, k.port): {'key_type': k.key_type, 'public_key': k.public_key}
            for k in SshHostKey.objects.all()}


def remember(address, port, result, now):
    """Ghi host key mới (TOFU) / đánh dấu khoá bị từ chối. Gọi ở luồng chính."""
    from .models import SshHostKey
    hk = result.get('hostkey')
    if not hk:
        return None
    obj = SshHostKey.objects.filter(address=address, port=port).first()
    if obj is None:
        obj = SshHostKey(address=address, port=port, key_type=hk['key_type'], public_key=hk['public_key'],
                         fingerprint=hk['fingerprint'], last_seen=now,
                         comments='Trusted on first use by netbox_monitor')
        obj.full_clean()
        obj.save()
        return 'new'
    if result.get('mismatch'):
        SshHostKey.objects.filter(pk=obj.pk).update(mismatch=result['mismatch'])
        return 'mismatch'
    SshHostKey.objects.filter(pk=obj.pk).update(last_seen=now, mismatch='')
    return 'known'
