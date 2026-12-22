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
# Phần thêm chỉ dùng khi Scan (không chạy mỗi phút trong HealthCheck), vẫn CHỈ ĐỌC:
#   lldp  : hàng xóm LLDP (lldpd) -> cable          virsh : VM KVM / libvirt (kết nối read-only)
#   pvevm / pvecl : VM + cụm Proxmox VE (pvesh, cần quyền đọc)   esxi : VM trên ESXi (vim-cmd)
EXTRA = r"""echo @@lldp; command -v lldpctl >/dev/null 2>&1 && lldpctl -f keyvalue 2>/dev/null
echo @@virsh; if command -v virsh >/dev/null 2>&1; then for d in $(virsh -r -c qemu:///system list --all --name 2>/dev/null); do echo "$d|$(virsh -r -c qemu:///system domstate "$d" 2>/dev/null | head -1)|$(virsh -r -c qemu:///system dominfo "$d" 2>/dev/null | awk -F: '/^CPU\(s\)/{gsub(/ /,"",$2);c=$2}/^Max memory/{gsub(/[^0-9]/,"",$2);m=$2}END{print c"|"m}')"; done; fi
echo @@pvevm; command -v pvesh >/dev/null 2>&1 && pvesh get /cluster/resources --type vm --output-format json 2>/dev/null
echo @@pvecl; command -v pvesh >/dev/null 2>&1 && pvesh get /cluster/status --output-format json 2>/dev/null
echo @@esxi; command -v vim-cmd >/dev/null 2>&1 && vim-cmd vmsvc/getallvms 2>/dev/null
echo @@cpu; grep -m1 -E '^(model name|Hardware|cpu model)' /proc/cpuinfo 2>/dev/null; grep -c ^processor /proc/cpuinfo
echo @@blk; lsblk -dnbo NAME,SIZE,TYPE,MODEL,SERIAL -P 2>/dev/null
"""
# Windows (OpenSSH for Windows): một script PowerShell CHỈ ĐỌC (CIM), in JSON giữa @@win và @@end.
# Chạy qua -EncodedCommand nên không phụ thuộc shell mặc định (cmd / PowerShell) và không lo thoát ký tự.
WIN_SCRIPT = r"""$ErrorActionPreference='SilentlyContinue'
$cs=Get-CimInstance Win32_ComputerSystem; $bios=Get-CimInstance Win32_BIOS; $os=Get-CimInstance Win32_OperatingSystem
$bb=Get-CimInstance Win32_BaseBoard; $cpu=@(Get-CimInstance Win32_Processor)
$cfg=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')
$up=$null; try{$up=[int]((Get-Date)-$os.LastBootUpTime).TotalSeconds}catch{}
$o=[ordered]@{
 host=$env:COMPUTERNAME; domain=$cs.Domain; vendor=$cs.Manufacturer; model=$cs.Model; serial=$bios.SerialNumber
 board=(($bb.Manufacturer,$bb.Product) -join ' '); bios=$bios.SMBIOSBIOSVersion
 os=$os.Caption; osver=$os.Version; uptime=$up
 cpu=@($cpu|%{[ordered]@{name=$_.Name;cores=$_.NumberOfCores;threads=$_.NumberOfLogicalProcessors;load=$_.LoadPercentage}})
 mem_kb=$os.TotalVisibleMemorySize; free_kb=$os.FreePhysicalMemory
 ram=@(Get-CimInstance Win32_PhysicalMemory|%{[ordered]@{slot=$_.DeviceLocator;size=$_.Capacity;vendor=$_.Manufacturer;part=$_.PartNumber;serial=$_.SerialNumber;speed=$_.Speed}})
 vol=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'|%{[ordered]@{id=$_.DeviceID;size=$_.Size;free=$_.FreeSpace}})
 drives=@(Get-CimInstance Win32_DiskDrive|%{[ordered]@{model=$_.Model;serial=$_.SerialNumber;size=$_.Size;bus=$_.InterfaceType}})
 nics=@(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True'|%{$n=$_;$c=$cfg|?{$_.Index -eq $n.Index}|Select -First 1
  [ordered]@{name=$n.NetConnectionID;descr=$n.Name;mac=$n.MACAddress;speed=$n.Speed;status=$n.NetConnectionStatus;ip=@($c.IPAddress);mask=@($c.IPSubnet)}})
}
'@@win'; $o|ConvertTo-Json -Depth 5 -Compress; '@@end'"""
WIN_COMMAND = 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + \
    base64.b64encode(WIN_SCRIPT.encode('utf-16-le')).decode()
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


def run(address, spec, known=None, extra=False):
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
        res['windows'] = 'windows' in (transport.remote_version or '').lower()
        chan.exec_command(WIN_COMMAND if res['windows'] else
                          COMMAND.replace('echo @@end', EXTRA + 'echo @@end') if extra else COMMAND)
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
    inv['lldp'] = parse_lldpctl(s.get('lldp', []))
    inv['virt'] = parse_virt(s)
    inv['components'] = linux_components(s, d)
    d['inventory'] = inv
    return d


JUNK_HW = re.compile(r'^(To be filled.*|Default string|None|Not Specified|System Serial Number|0+|Unknown|'
                     r'SerNum\d*|Base Board.*|O\.E\.M\.|Chassis Serial.*)$', re.I)


def _clean(v):
    v = str(v or '').strip()
    return '' if not v or JUNK_HW.match(v) else v


def _gb(n, binary=False):
    """Byte -> chuỗi dung lượng: ổ đĩa theo hệ 10 (512 GB như nhãn hãng), RAM theo hệ 2 (thanh 8 GB = 8 GiB)."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return ''
    unit = 1024 ** 3 if binary else 1e9
    return f'{n / (unit * (1024 if binary else 1000)):.1f} TB' if n >= unit * 1000 else f'{round(n / unit)} GB'


def linux_components(s, d):
    """CPU + ổ đĩa vật lý (lsblk) -> [{'name', 'kind', 'model', 'serial', 'vendor', 'descr'}]."""
    out = []
    cpu = s.get('cpu', [])
    if cpu and ':' in cpu[0]:
        out.append({'name': 'CPU', 'kind': 'cpu', 'model': cpu[0].split(':', 1)[1].strip(), 'serial': '',
                    'vendor': '', 'descr': f"{_int(cpu[-1], '?')} threads"})
    if d.get('mem_mb'):
        out.append({'name': 'RAM', 'kind': 'memory', 'model': '', 'serial': '', 'vendor': '',
                    'descr': f"{round(d['mem_mb'] / 1024)} GB"})
    for line in s.get('blk', []):
        kv = dict(re.findall(r'(\w+)="([^"]*)"', line))
        if kv.get('TYPE') != 'disk' or re.match(r'^(loop|ram|zram|sr|fd)', kv.get('NAME', '')):
            continue
        out.append({'name': f"Disk {kv.get('NAME')}", 'kind': 'disk', 'model': _clean(kv.get('MODEL')),
                    'serial': _clean(kv.get('SERIAL')), 'vendor': '', 'descr': _gb(kv.get('SIZE'))})
    return out


def _cidr(ip, mask):
    import ipaddress
    try:
        if ':' in ip:
            if ip.lower().startswith('fe80'):
                return ''
            return f'{ip}/{int(mask)}' if str(mask).isdigit() else f'{ip}/64'
        return str(ipaddress.ip_interface(f'{ip}/{mask}'))
    except ValueError:
        return ''


def parse_windows(text):
    """JSON của WIN_SCRIPT -> cùng cấu trúc với parse() (để inventory.apply / HealthCheck dùng chung)."""
    import json
    raw = text.split('@@win', 1)[1].split('@@end', 1)[0].strip()
    w = json.loads(raw)
    lst = lambda v: v if isinstance(v, list) else ([] if v is None else [v])
    mem_kb, free_kb = _int(w.get('mem_kb')), _int(w.get('free_kb'))
    cpus = lst(w.get('cpu'))
    loads = [c.get('load') for c in cpus if c.get('load') is not None]
    d = {'uptime': w.get('uptime'), 'cpu': round(sum(loads) / len(loads)) if loads else None,
         'mem': round((mem_kb - free_kb) * 100 / mem_kb) if mem_kb and free_kb is not None else None,
         'disk': None, 'disks': {}, 'ifaces': {}, 'temps': {}, 'fans': {},
         'ncpu': sum(_int(c.get('threads'), 0) for c in cpus) or None,
         'mem_mb': round(mem_kb / 1024) if mem_kb else None, 'disk_mb': None}
    sizes = {}
    for v in lst(w.get('vol')):
        size, free = _int(v.get('size'), 0), _int(v.get('free'), 0)
        if size:
            d['disks'][v.get('id')] = round((size - free) * 100 / size)
            sizes[v.get('id')] = round(size / 1048576)
    if d['disks']:
        d['disk'] = d['disks'].get('C:', max(d['disks'].values()))
        d['disk_mb'] = sizes.get('C:', max(sizes.values()))
    inv = {'hostname': w.get('host') or '', 'os_id': 'windows', 'os_name': w.get('os') or '',
           'kernel': w.get('osver') or '', 'vendor': _clean(w.get('vendor')), 'model': _clean(w.get('model')),
           'serial': _clean(w.get('serial')), 'domain': w.get('domain') or '', 'interfaces': {}, 'lldp': [],
           'virt': None}
    for n in lst(w.get('nics')):
        name = (n.get('name') or n.get('descr') or '').strip()
        if not name:
            continue
        speed = _int(n.get('speed'))
        speed = round(speed / 1e6) if speed and speed < 10 ** 12 else None     # bps -> Mbps
        up = n.get('status') == 2
        ips = [c for c in (_cidr(ip, m) for ip, m in zip(lst(n.get('ip')), lst(n.get('mask')))) if c]
        inv['interfaces'][name[:64]] = {'mac': (n.get('mac') or '').upper(), 'mtu': None, 'physical': True,
                                        'enabled': up, 'speed': speed, 'ips': ips, 'descr': n.get('descr') or ''}
        d['ifaces'][name.lower()] = {'status': 'up' if up else 'down', 'speed': speed, 'in': None, 'out': None,
                                     'err': None}
    comps = []
    for i, c in enumerate(cpus):
        comps.append({'name': f'CPU {i}' if len(cpus) > 1 else 'CPU', 'kind': 'cpu', 'model': (c.get('name') or '').strip(),
                      'serial': '', 'vendor': '', 'descr': f"{c.get('cores')} cores / {c.get('threads')} threads"})
    for r in lst(w.get('ram')):
        comps.append({'name': f"RAM {r.get('slot') or ''}".strip(), 'kind': 'memory', 'model': _clean(r.get('part')),
                      'serial': _clean(r.get('serial')), 'vendor': _clean(r.get('vendor')),
                      'descr': ' '.join(x for x in (_gb(r.get('size'), True), r.get('speed') and f"{r['speed']} MHz") if x)})
    for i, dr in enumerate(lst(w.get('drives'))):
        comps.append({'name': f'Disk {i}', 'kind': 'disk', 'model': _clean(dr.get('model')),
                      'serial': _clean(dr.get('serial')), 'vendor': '',
                      'descr': ' '.join(x for x in (_gb(dr.get('size')), dr.get('bus') or '') if x)})
    if _clean(w.get('board')):
        comps.append({'name': 'Mainboard', 'kind': 'board', 'model': _clean(w.get('board')), 'serial': '', 'vendor': '',
                      'descr': f"BIOS {w.get('bios') or ''}".strip()})
    inv['components'] = comps
    d['inventory'] = inv
    return d


def parse_lldpctl(lines):
    """lldpctl -f keyvalue -> [{'local', 'name', 'port', 'port_descr', 'mgmt_ip', 'proto'}]."""
    by = {}
    for line in lines:
        key, _, val = line.partition('=')
        p = key.split('.')
        if len(p) < 4 or p[0] != 'lldp':
            continue
        by.setdefault(p[1], {})['.'.join(p[2:])] = val.strip()
    out = []
    for local, kv in by.items():
        port = kv.get('port.ifname') or kv.get('port.local') or kv.get('port.descr') or kv.get('port.mac') or ''
        name = kv.get('chassis.name') or ''
        if name or kv.get('chassis.mgmt-ip'):
            out.append({'local': local, 'name': name, 'port': port, 'port_descr': kv.get('port.descr', ''),
                        'mgmt_ip': kv.get('chassis.mgmt-ip', '').split(',')[0], 'proto': 'lldp'})
    return out


def parse_virt(s):
    """Máy ảo hoá: Proxmox (pvesh JSON) > ESXi (vim-cmd) > KVM/libvirt (virsh). None = không phải máy ảo hoá."""
    import json

    def js(name):
        text = '\n'.join(s.get(name, [])).strip()
        try:
            return json.loads(text) if text.startswith('[') else None
        except ValueError:
            return None
    pve, pvecl = js('pvevm'), js('pvecl')
    if pve is not None or pvecl is not None:
        cl = next((x for x in pvecl or [] if x.get('type') == 'cluster'), {})
        vms = [{'name': str(v.get('name') or f"vm{v.get('vmid')}"), 'status': 'active' if v.get('status') == 'running'
                else 'offline', 'vcpus': v.get('maxcpu'), 'memory_mb': round((v.get('maxmem') or 0) / 1048576) or None,
                'node': v.get('node', ''), 'type': v.get('type', '')} for v in pve or [] if v.get('template') != 1]
        return {'kind': 'proxmox', 'cluster': cl.get('name', ''),
                'nodes': [x.get('name') for x in pvecl or [] if x.get('type') == 'node'], 'vms': vms}
    esxi = [ln for ln in s.get('esxi', []) if re.match(r'^\d+\s', ln)]
    if esxi:
        vms = []
        for ln in esxi:
            cols = re.split(r'\s{2,}', ln.strip())
            if len(cols) >= 2:
                vms.append({'name': cols[1], 'status': '', 'vcpus': None, 'memory_mb': None, 'node': ''})
        return {'kind': 'esxi', 'cluster': '', 'nodes': [], 'vms': vms}
    kvm = []
    for ln in s.get('virsh', []):
        p = ln.split('|')
        if len(p) >= 4 and p[0]:
            kvm.append({'name': p[0], 'status': 'active' if p[1].strip() == 'running' else 'offline',
                        'vcpus': _int(p[2]), 'memory_mb': round(_int(p[3], 0) / 1024) or None, 'node': ''})
    if kvm:
        return {'kind': 'kvm', 'cluster': '', 'nodes': [], 'vms': kvm}
    return None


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


def poll(address, spec, known=None, disk_exclude=None, extra=False):
    """run() + parse(): {'data': dict | None, 'error', 'hostkey', 'mismatch'}. extra=True: thêm LLDP + máy ảo (Scan)."""
    r = run(address, spec, known, extra)
    data = None
    if r['ok']:
        try:
            data = parse_windows(r['output']) if '@@win' in r['output'] else parse(r['output'], disk_exclude)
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
