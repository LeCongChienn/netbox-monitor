"""Custom script: quét hệ thống thật và đồng bộ vào NetBox (giống Network discovery của Zabbix, nhưng NetBox là đích).

Hai nguồn:
  1. Quét mạng các Prefix trong IPAM (mặc định: prefix gắn tag "discover"):
       ping ICMP + cổng TCP (mặc định CHỈ cổng 22/SSH: nhiều nơi đóng mọi cổng khác vì bảo mật)
       + banner SSH (đoán OS mà không cần đăng nhập) + đăng nhập SSH nếu chọn SSH credential (hostname, OS, CPU,
       RAM, interface) + SNMP (thử lần lượt các SNMP credential, nếu có) + DNS ngược
       - IP chưa có trong IPAM            -> tạo IP Address (tag "discovered")
       - IP mới + chưa có máy tương ứng   -> tạo Device hoặc VM (đoán theo các máy đã có cùng prefix), interface eth0,
                                             Primary IPv4, platform đoán từ sysDescr / cổng mở, mon_method phù hợp
       - IP đã có và đã gắn máy           -> chỉ báo "đang sống"
       - IP đã có trong IPAM nhưng không trả lời -> chỉ báo, không xoá gì
  2. Docker (qua docker-proxy, chỉ đọc): container chưa có -> VM trong cluster Docker (interface theo network, IP),
     container đã bị xoá -> VM chuyển Offline; container xuất hiện lại -> Active.

NetBox vẫn là nguồn sự thật: không xoá đối tượng nào, mặc định chỉ xem trước (bỏ chọn Commit).
Có thể đặt lịch (vd. mỗi 60 phút, có Commit) để NetBox tự cập nhật theo hệ thống.
Máy mới gắn tag "discovered" -> lọc ở Monitor -> Phủ giám sát hoặc danh sách Device/VM ?tag=discovered.
"""
import asyncio
import ipaddress
import json
import os
import re
import socket
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from django.utils import timezone
from django.utils.text import slugify

from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Platform, Site
from extras.models import Tag
from extras.scripts import BooleanVar, MultiObjectVar, ObjectVar, Script, StringVar
from ipam.models import IPAddress, Prefix
from virtualization.models import Cluster, VirtualMachine, VMInterface

from netbox_monitor import sshprobe
from netbox_monitor.inventory import summary as ssh_summary
from netbox_monitor.models import SnmpCredential, SshCredential, TagJob
from netbox_monitor.probe import HAS_SNMP, icmp_ping, snmp_system, tcp_rtt

DOCKER_URL = os.environ.get("MON_DOCKER_URL", "http://docker-proxy:2375")
TAG_DISCOVER, TAG_DISCOVERED = "discover", "discovered"
MAX_HOSTS = 4096          # prefix lớn hơn bị bỏ qua (Docker /16 -> dùng nguồn Docker)
TCP_SCAN_MAX = 256        # prefix lớn hơn /24 chỉ ping, không quét cổng (tránh quá lâu)
WINDOWS_PORTS = {135, 445, 3389}

# đoán platform: (regex trên sysDescr / dấu hiệu, từ khoá tìm trong tên/slug Platform của NetBox)
PLATFORM_HINTS = [
    (re.compile(r"windows", re.I), ("windows",)),
    (re.compile(r"ubuntu", re.I), ("ubuntu",)),
    (re.compile(r"debian", re.I), ("debian",)),
    (re.compile(r"routeros|mikrotik", re.I), ("routeros", "router")),
    (re.compile(r"cisco|ios", re.I), ("cisco", "ios")),
    (re.compile(r"alpine", re.I), ("alpine",)),
]
# chỉ biết "Linux" chung chung (sysDescr Linux / cổng SSH) -> chỉ nhận Platform có slug đúng "linux", không đoán bừa


def ssh_banner(ip, port=22, timeout=2):
    """Banner SSH (vd. 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13') - đoán OS mà không cần đăng nhập."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(256).decode("ascii", "replace").strip()
            return data.splitlines()[0][:120] if data.startswith("SSH-") else ""
    except OSError:
        return ""


def rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


CANARIES = ("192.0.2.1", "198.51.100.1")    # TEST-NET (RFC 5737): không bao giờ có máy thật


def intercepted_ports(ports, timeout=0.8):
    """Cổng "mở" cả trên địa chỉ không tồn tại = bị proxy / antivirus (web shield) / NAT chặn bắt trả lời thay."""
    with ThreadPoolExecutor(max_workers=16) as ex:
        pairs = [(c, p) for c in CANARIES for p in ports]
        hits = list(ex.map(lambda cp: tcp_rtt(cp[0], cp[1], timeout=timeout), pairs))
    return sorted({p for (_, p), rtt in zip(pairs, hits) if rtt is not None})


def sweep(hosts, ports, timeout=0.8, workers=256):
    """Ping + dò cổng song song trên toàn bộ (IP x cổng), rồi DNS ngược cho IP sống."""
    with ThreadPoolExecutor(max_workers=workers) as ex:
        pings = list(ex.map(lambda h: icmp_ping(h, count=1, timeout=timeout), hosts))
        pairs = [(h, p) for h in hosts for p in ports]
        rtts = list(ex.map(lambda hp: tcp_rtt(hp[0], hp[1], timeout=timeout), pairs))
        open_ports = {}
        for (h, p), rtt in zip(pairs, rtts):
            if rtt is not None:
                open_ports.setdefault(h, []).append(p)
        results = []
        for h, ping in zip(hosts, pings):
            ok = bool(ping and ping["ok"])
            results.append({"ip": h, "alive": ok or h in open_ports, "ping": ok, "rtt": ping and ping["rtt"],
                            "ports": open_ports.get(h, []), "dns": ""})
        alive = [r for r in results if r["alive"]]
        for r, name in zip(alive, ex.map(lambda r: rdns(r["ip"]), alive)):
            r["dns"] = name
    return results


async def snmp_many(jobs):
    """jobs: [(ip, [spec, ...])] -> [(sysinfo, spec) | (None, None)], thử lần lượt credential cho mỗi IP."""
    async def one(ip, specs):
        for spec in specs:
            info, _ = await snmp_system(ip, dict(spec, timeout=1, retries=0))
            if info:
                return info, spec
        return None, None
    return await asyncio.gather(*(one(ip, specs) for ip, specs in jobs))


class NetworkDiscovery(Script):
    class Meta:
        name = "Discovery: quét mạng & đồng bộ vào NetBox"
        description = ("Quét prefix trong IPAM (ping / TCP / SNMP / DNS) và container Docker, tạo IP, Device/VM còn "
                       "thiếu (bỏ Commit để xem trước)")
        commit_default = False
        scheduling_enabled = True
        job_timeout = 1200

    prefixes = MultiObjectVar(model=Prefix, required=False, label="Prefixes",
                              description='Bỏ trống = các prefix Active gắn tag "discover"')
    ports = StringVar(required=False, default="22", label="TCP ports to probe",
                      description="Mặc định chỉ SSH (22). Thêm cổng khác nếu cần, vd. 22,80,443,3389")
    ssh_credentials = MultiObjectVar(model=SshCredential, required=False, label="SSH credentials",
                                     description="Thử đăng nhập SSH (cổng của credential) để lấy hostname / OS / "
                                                 "CPU / RAM / interface. Host key mới được ghi nhớ (TOFU)")
    create_hosts = BooleanVar(default=True, label="Create Device/VM for new IPs")
    new_kind = StringVar(required=False, default="auto", label="New host type",
                         description="auto (theo máy đã có cùng prefix) / device / vm")
    vm_cluster = ObjectVar(model=Cluster, required=False, label="Cluster for new VMs",
                           description="Khi tạo dạng VM mà không suy ra được cluster")
    site = ObjectVar(model=Site, required=False, label="Default site",
                     description="Khi prefix không gắn site")
    enable_monitoring = BooleanVar(default=False, label='Tag new hosts "monitor" (start monitoring)')
    sync_docker = BooleanVar(default=True, label="Sync Docker containers")
    docker_cluster = ObjectVar(model=Cluster, required=False, label="Docker cluster",
                               description="Bỏ trống = cluster có loại chứa chữ Docker")
    mark_missing = BooleanVar(default=True, label="Removed containers -> VM Offline")

    # -------------------------------------------------------------------
    def run(self, data, commit):
        self.data = data
        self.now = timezone.now()
        self.tag_discovered, _ = Tag.objects.get_or_create(
            slug=TAG_DISCOVERED, defaults={"name": TAG_DISCOVERED, "color": "2196f3",
                                           "description": "Tạo tự động bởi script Discovery: quét mạng"})
        self.tag_monitor = Tag.objects.filter(slug="monitor").first()
        self.stats = Counter()
        self.ports = sorted({int(p) for p in re.split(r"[,; ]+", data.get("ports") or "") if p.isdigit()
                             and 0 < int(p) < 65536})
        bad = intercepted_ports(self.ports)
        if bad:
            self.log_warning(f"Cổng {bad} \"mở\" cả trên địa chỉ không tồn tại ({', '.join(CANARIES)}): có proxy / "
                             "antivirus / NAT chặn bắt kết nối trên đường đi -> bỏ các cổng này khi dò")
            self.ports = [p for p in self.ports if p not in bad]
        prefixes = list(data.get("prefixes") or Prefix.objects.filter(tags__slug=TAG_DISCOVER, status="active"))
        if not prefixes and not data.get("sync_docker"):
            self.log_failure('Chưa chọn prefix nào và chưa có prefix Active gắn tag "discover"')
            return 'Status: NOTHING TO SCAN · chưa có prefix (chọn prefix hoặc gắn tag "discover") và đã tắt đồng bộ Docker'
        if not prefixes:
            self.log_info('Không quét mạng: chưa chọn prefix và chưa có prefix gắn tag "discover"')
        for prefix in prefixes:
            self.scan_prefix(prefix)
        if data.get("sync_docker"):
            self.sync_containers()
        s = self.stats
        return "\n".join([
            "Mode: " + ("COMMIT (đã ghi vào NetBox)" if commit else "PREVIEW (chưa ghi, chọn Commit để áp dụng)"),
            f"Prefixes: {len(prefixes)} · scanned {s['scanned']} IP · alive {s['alive']}",
            f"SSH login OK: {s['ssh_ok']}" + ("" if data.get("ssh_credentials") else " (chưa chọn SSH credential)"),
            f"Known (đã có trong NetBox): {s['known']}",
            f"New: {s['ip_new']} IP · {s['dev_new']} Device · {s['vm_new']} VM",
            f"In IPAM but no response: {s['ip_silent']}",
            f"Docker: {s['ct_known']} running · {s['ct_stopped']} stopped · {s['ct_new']} new · "
            f"{s['ct_missing']} removed -> offline"
            if data.get("sync_docker") else "Docker: skipped",
        ])

    # ------------------------------------------------------------------- quét mạng
    def scan_prefix(self, prefix):
        net = prefix.prefix
        if net.version != 4:
            self.log_info(f"Bỏ qua {net}: chỉ hỗ trợ IPv4", prefix)
            return
        hosts = [str(h) for h in ipaddress.ip_network(str(net)).hosts()]
        if len(hosts) > MAX_HOSTS:
            self.log_warning(f"Bỏ qua {net}: {len(hosts)} địa chỉ (giới hạn {MAX_HOSTS}). Mạng Docker /16 được đồng "
                             "bộ bằng nguồn Docker", prefix)
            return
        ports = self.ports if len(hosts) <= TCP_SCAN_MAX else []
        self.log_info(f"Quét {net} ({len(hosts)} địa chỉ{', chỉ ping' if not ports else ''})", prefix)
        known = {}
        for ip in IPAddress.objects.filter(address__net_host_contained=str(net)).prefetch_related("assigned_object"):
            known[str(ip.address.ip)] = ip
        results = sweep(hosts, ports)
        # cổng mở trên quá nửa số địa chỉ của prefix -> cũng coi là bị chặn bắt (không phải máy thật)
        if len(hosts) >= 16:
            freq = Counter(p for r in results for p in r["ports"])
            bad = sorted(p for p, n in freq.items() if n >= len(hosts) * 0.5)
            if bad:
                self.log_warning(f"{net}: cổng {bad} trả lời ở {max(freq[p] for p in bad)}/{len(hosts)} địa chỉ "
                                 "(bị chặn bắt) -> không dùng để phát hiện máy", prefix)
                for r in results:
                    r["ports"] = [p for p in r["ports"] if p not in bad]
                    r["alive"] = r["ping"] or bool(r["ports"])
        self.stats["scanned"] += len(hosts)
        alive = [r for r in results if r["alive"]]
        self.stats["alive"] += len(alive)

        # SNMP cho IP sống (thử mọi credential, credential "Lab v2c" trước)
        specs = [c.as_spec() for c in SnmpCredential.objects.order_by("name")]
        if HAS_SNMP and specs and alive:
            for r, (info, spec) in zip(alive, asyncio.run(snmp_many([(r["ip"], specs) for r in alive]))):
                r["snmp"], r["cred"] = info, spec
        self.probe_ssh(alive)
        kind, cluster = self.kind_for_prefix(prefix)

        for r in alive:
            ip = known.get(r["ip"])
            if ip is not None and ip.assigned_object is not None:
                self.stats["known"] += 1
                host = getattr(ip.assigned_object, "parent_object", None) or ip.assigned_object
                self.log_success(f"[OK] {r['ip']} · đã có trong NetBox: {host} · {self.describe(r)}", host)
                continue
            if ip is None:
                ip = self.create_ip(r, prefix)
            if not self.data.get("create_hosts"):
                continue
            if ip.assigned_object is None and ip.pk and r["ip"] in known:
                # IP đã khai trong IPAM nhưng cố ý chưa gắn máy (vd. gateway NAT): không tự tạo máy
                self.log_info(f"{r['ip']} đang sống, đã có trong IPAM nhưng chưa gắn máy: {self.describe(r)}", ip)
                continue
            self.create_host(r, ip, prefix, kind, cluster)

        alive_ips = {r["ip"] for r in alive}
        silent = 0
        for addr, ip in known.items():
            if addr not in alive_ips and ip.status == "active":
                silent += 1
                self.stats["ip_silent"] += 1
                self.log_warning(f"[NO RESPONSE] {addr} có trong IPAM ({ip.assigned_object or 'chưa gắn'}) nhưng không "
                                 "trả lời ping / cổng TCP (máy tắt hoặc firewall chặn)", ip)
        new_ips = sum(1 for r in alive if r["ip"] not in known)
        self.log_info(f"Kết quả {net}: {len(hosts)} địa chỉ · {len(alive)} alive · {len(alive) - new_ips} đã có "
                      f"trong IPAM · {new_ips} mới · {silent} trong IPAM không trả lời", prefix)

    def probe_ssh(self, alive):
        """Banner SSH cho mọi máy mở cổng SSH; đăng nhập (chỉ đọc) bằng SSH credential đã chọn để lấy thông tin máy."""
        creds = list(self.data.get("ssh_credentials") or [])
        targets = [r for r in alive if 22 in r["ports"] or any(c.port in r["ports"] for c in creds)]
        if not targets:
            return
        with ThreadPoolExecutor(max_workers=32) as pool:
            for r, banner in zip(targets, pool.map(lambda r: ssh_banner(r["ip"]) if 22 in r["ports"] else "",
                                                     targets)):
                r["ssh_banner"] = banner
        if not creds:
            return
        if not sshprobe.HAS_SSH:
            self.log_warning("Thiếu thư viện paramiko trong image: bỏ qua đăng nhập SSH")
            return
        known = sshprobe.known_keys()
        specs = [(c, c.as_spec()) for c in creds]

        def login(r):
            last = None
            for cred, spec in specs:
                if cred.port not in r["ports"]:
                    continue
                res = sshprobe.poll(r["ip"], spec, known)
                last = (cred, res)
                if res["data"] is not None or res["mismatch"]:
                    break                            # thành công, hoặc host key sai: dừng, không thử tiếp
            return last

        with ThreadPoolExecutor(max_workers=16) as pool:
            for r, last in zip(targets, pool.map(login, targets)):
                if last is None:
                    continue
                cred, res = last
                state = sshprobe.remember(r["ip"], cred.port, res, self.now)
                if res["mismatch"]:
                    self.log_failure(f"[SECURITY] {r['ip']}:{cred.port} host key KHÔNG khớp khoá đã lưu "
                                     f"({res['mismatch']}) - có thể bị giả mạo / máy cài lại. Không đăng nhập")
                elif res["data"] is not None:
                    r["ssh"], r["ssh_cred"] = res["data"], cred
                    self.stats["ssh_ok"] += 1
                    if state == "new":
                        self.log_info(f"{r['ip']}:{cred.port} ghi nhớ host key {res['hostkey']['fingerprint']} (TOFU)")
                else:
                    self.log_info(f"{r['ip']}: SSH mở nhưng đăng nhập không được ({res['error']})")

    def kind_for_prefix(self, prefix):
        """auto: prefix có nhiều VM hơn Device (bỏ adapter ảo phía host, vd. VMnet8) -> VM trong cluster của chúng."""
        choice = (self.data.get("new_kind") or "auto").lower()
        vm_cluster = self.data.get("vm_cluster")
        if choice == "device":
            return "device", None
        if choice == "vm":
            return "vm", vm_cluster
        vms, devs, hypervisors = Counter(), 0, set()
        for ip in IPAddress.objects.filter(address__net_host_contained=str(prefix.prefix)):
            o = ip.assigned_object
            if isinstance(o, VMInterface) and o.virtual_machine.cluster_id:
                vms[o.virtual_machine.cluster] += 1
            elif isinstance(o, Interface) and o.type == "virtual":
                hypervisors.add(o.device_id)        # adapter ảo phía host (VMnet1/8...) -> mạng của hypervisor
            elif isinstance(o, Interface):
                devs += 1
        if vms and sum(vms.values()) >= devs:
            return "vm", vms.most_common(1)[0][0]
        if hypervisors and not devs:
            # mạng chỉ có adapter ảo của host: máy mới là VM, thuộc cluster của các VM đang chạy trên host đó
            hosted = Counter(vm.cluster for vm in VirtualMachine.objects.filter(device_id__in=hypervisors,
                                                                                 cluster__isnull=False))
            if hosted:
                return "vm", hosted.most_common(1)[0][0]
            if self.data.get("vm_cluster"):
                return "vm", self.data["vm_cluster"]
        return "device", None

    @staticmethod
    def describe(r):
        bits = []
        if r.get("dns"):
            bits.append(f"DNS {r['dns']}")
        if r.get("snmp"):
            bits.append(f"SNMP {r['snmp'].get('sysName', '?')} ({(r['snmp'].get('sysDescr') or '')[:60]})")
        if r.get("ssh"):
            bits.append(f"SSH {ssh_summary(r['ssh'])}")
        elif r.get("ssh_banner"):
            bits.append(r["ssh_banner"][:60])
        if r["ports"]:
            bits.append(f"ports {', '.join(map(str, r['ports']))}")
        if r["ping"]:
            bits.append(f"ping {r['rtt']:.1f} ms" if r["rtt"] is not None else "ping")
        return " · ".join(bits) or "alive"

    def create_ip(self, r, prefix):
        dns = r.get("dns") or ""
        ip = IPAddress(address=f"{r['ip']}/{prefix.prefix.prefixlen}", vrf=prefix.vrf, status="active",
                       dns_name=dns[:255] if re.match(r"^[\w.-]+$", dns) else "",
                       description=f"Discovered {self.now:%Y-%m-%d} · {self.describe(r)}"[:200])
        ip.full_clean()
        ip.save()
        ip.tags.add(self.tag_discovered)
        self.stats["ip_new"] += 1
        self.log_success(f"IP mới {ip.address}: {self.describe(r)}", ip)
        return ip

    def guess_platform(self, r):
        inv = (r.get("ssh") or {}).get("inventory") or {}
        text = (r.get("snmp") or {}).get("sysDescr") or " ".join(
            filter(None, [inv.get("os_id"), inv.get("os_name")])) or r.get("ssh_banner", "")
        if not text and WINDOWS_PORTS & set(r["ports"]):
            text = "windows"
        for rx, keys in PLATFORM_HINTS:
            if rx.search(text):
                for k in keys:
                    p = Platform.objects.filter(slug__icontains=k).first() or Platform.objects.filter(
                        name__icontains=k).first()
                    if p:
                        return p
                return None
        if re.search(r"linux", text, re.I) or (not text and 22 in r["ports"]):
            return Platform.objects.filter(slug="linux").first()
        return None

    def host_name(self, r):
        ssh_host = ((r.get("ssh") or {}).get("inventory") or {}).get("hostname", "")
        name = ((r.get("snmp") or {}).get("sysName") or ssh_host.split(".")[0] or r.get("dns", "").split(".")[0]
                or f"host-{r['ip'].replace('.', '-')}")
        return re.sub(r"[^\w.\-]", "-", name)[:64]

    def ssh_job(self, r):
        """Tag job Monitor đang bật dùng đúng SSH credential vừa đăng nhập được (vd. tag monitor-ssh)."""
        if not r.get("ssh_cred"):
            return None
        return TagJob.objects.filter(job_type="monitor", enabled=True, method="ssh",
                                     ssh_credential=r["ssh_cred"]).select_related("tag").first()

    def mon_fields(self, r):
        if r.get("ssh"):
            # có tag job SSH -> để tag job quyết định (gỡ tag là đổi cách giám sát); không có -> ghi đè trên máy
            return {} if self.ssh_job(r) else {"mon_method": "ssh"}
        if r.get("snmp"):
            return {"mon_method": "snmp"}
        if r["ports"]:
            return {"mon_method": "tcp", "mon_ports": ",".join(map(str, r["ports"]))}
        return {"mon_method": "icmp"}

    def create_host(self, r, ip, prefix, kind, cluster):
        name = self.host_name(r)
        twin = Device.objects.filter(name__iexact=name).first() or VirtualMachine.objects.filter(name__iexact=name).first()
        if twin:
            self.log_warning(f"{r['ip']}: tên '{name}' trùng {twin._meta.verbose_name} đã có, không tạo máy mới. "
                             f"Nếu IP này thuộc máy đó, gắn IP vào interface của nó", twin)
            return
        site = prefix.scope if isinstance(prefix.scope, Site) else (self.data.get("site") or Site.objects.first())
        role, _ = DeviceRole.objects.get_or_create(slug="discovered", defaults={
            "name": "Discovered (unclassified)", "color": "2196f3", "vm_role": True,
            "description": "Máy do Discovery tạo, cần phân loại lại"})
        platform = self.guess_platform(r)
        common = dict(name=name, role=role, platform=platform, status="active",
                      description=self.describe(r)[:200],
                      comments=f"Tạo tự động bởi Discovery ngày {self.now:%Y-%m-%d %H:%M} từ prefix {prefix.prefix}.")
        if kind == "vm":
            cluster = cluster or self.data.get("vm_cluster")
            if cluster is None:
                self.log_warning(f"{r['ip']}: không biết cluster cho VM mới (chọn 'Cluster cho VM mới'), tạo Device",
                                 ip)
                kind = "device"
        if kind == "vm":
            obj = VirtualMachine(cluster=cluster, site=getattr(cluster, "_site", None) or site, **common)
            obj.full_clean()
            obj.save()
            itf = VMInterface(virtual_machine=obj, name="eth0")
            self.stats["vm_new"] += 1
        else:
            mfr, _ = Manufacturer.objects.get_or_create(slug="generic", defaults={"name": "Generic"})
            dtype, _ = DeviceType.objects.get_or_create(slug="generic-discovered", defaults={
                "manufacturer": mfr, "model": "Thiết bị phát hiện (chưa rõ model)", "u_height": 0})
            obj = Device(device_type=dtype, site=site, **common)
            obj.full_clean()
            obj.save()
            itf = Interface(device=obj, name="eth0", type="other")
            self.stats["dev_new"] += 1
        itf.full_clean()
        itf.save()
        ip.snapshot()
        ip.assigned_object = itf
        ip.save()
        obj.snapshot()
        obj.primary_ip4 = ip
        obj.custom_field_data.update(self.mon_fields(r))
        obj.save()
        obj.tags.add(self.tag_discovered)
        job = self.ssh_job(r)
        if self.data.get("enable_monitoring") and job:
            obj.tags.add(job.tag)
        elif self.data.get("enable_monitoring") and self.tag_monitor:
            obj.tags.add(self.tag_monitor)
        self.log_success(f"Tạo {'VM' if kind == 'vm' else 'Device'} '{name}' ({r['ip']}"
                         f"{', ' + str(platform) if platform else ''}{', cluster ' + str(cluster) if kind == 'vm' else ''})",
                         obj)

    # ------------------------------------------------------------------- Docker
    # ⚠️ Không đặt tên method trùng tên biến của script (vd sync_docker): method khai báo sau sẽ đè mất
    # BooleanVar → ô đó biến khỏi form và data.get(...) luôn rỗng.
    def sync_containers(self):
        cluster = self.data.get("docker_cluster") or Cluster.objects.filter(type__name__icontains="docker").first()
        if cluster is None:
            self.log_warning("Không có cluster Docker (tạo cluster loại Docker hoặc chọn 'Cluster Docker')")
            return
        try:
            with urllib.request.urlopen(f"{DOCKER_URL}/containers/json?all=1", timeout=8) as resp:
                containers = json.load(resp)
        except Exception as exc:
            self.log_failure(f"Không đọc được Docker API ({DOCKER_URL}): {exc}")
            return
        existing = {vm.name: vm for vm in VirtualMachine.objects.filter(cluster=cluster)}
        role = DeviceRole.objects.filter(slug="container").first()
        seen = set()
        for c in containers:
            name = c["Names"][0].lstrip("/")
            seen.add(name)
            vm = existing.get(name)
            if vm is not None:
                if vm.status == "offline" and self.data.get("mark_missing"):
                    vm.snapshot()
                    vm.status = "active"
                    vm.save()
                    self.log_success(f"Container {name} xuất hiện lại -> Active", vm)
                else:
                    running = c.get("State") == "running"
                    self.stats["ct_known" if running else "ct_stopped"] += 1
                    (self.log_success if running else self.log_warning)(
                        f"[{'OK' if running else 'STOPPED'}] Container {name} · {c.get('State')} · "
                        f"{c.get('Status', '')} · {c.get('Image', '')} · VM {vm.get_status_display()}", vm)
                continue
            image = c.get("Image", "")
            platform = next((Platform.objects.filter(slug__icontains=k).first() for k in ("alpine", "debian", "ubuntu")
                             if k in image.lower()), None)
            project = (c.get("Labels") or {}).get("com.docker.compose.project", "")
            vm = VirtualMachine(name=name[:64], cluster=cluster, site=getattr(cluster, "_site", None), role=role,
                                platform=platform, status="active", description=image[:200],
                                comments=f"Container Docker, compose project `{project or '-'}`, tạo tự động bởi "
                                         f"Discovery ngày {self.now:%Y-%m-%d %H:%M}.")
            vm.full_clean()
            vm.save()
            primary = None
            for net, ep in ((c.get("NetworkSettings") or {}).get("Networks") or {}).items():
                itf = VMInterface(virtual_machine=vm, name=net[:64])
                itf.full_clean()
                itf.save()
                if ep.get("IPAddress"):
                    addr = f"{ep['IPAddress']}/{ep.get('IPPrefixLen') or 16}"
                    ip = IPAddress.objects.filter(address__net_host=ep["IPAddress"]).first()
                    if ip is None:
                        ip = IPAddress(address=addr, status="active", description=f"Container {name}")
                        ip.full_clean()
                        ip.save()
                        ip.tags.add(self.tag_discovered)
                    if ip.assigned_object is None:
                        ip.snapshot()
                        ip.assigned_object = itf
                        ip.save()
                        primary = primary or ip
            vm.snapshot()
            vm.primary_ip4 = primary
            vm.custom_field_data["mon_method"] = "docker"
            vm.save()
            tags = [self.tag_discovered] + [t for t in Tag.objects.filter(slug__in=["docker", "lab"])]
            if self.data.get("enable_monitoring") and self.tag_monitor:
                tags.append(self.tag_monitor)
            vm.tags.add(*tags)
            self.stats["ct_new"] += 1
            self.log_success(f"Tạo VM cho container {name} ({image}, {c.get('State')})", vm)

        for name, vm in existing.items():
            if name in seen or vm.custom_field_data.get("mon_method") != "docker":
                continue
            if vm.status == "offline":
                self.log_info(f"[OFFLINE] Container {name} vẫn không có trên Docker (VM đã Offline)", vm)
            else:
                self.stats["ct_missing"] += 1
                if self.data.get("mark_missing"):
                    vm.snapshot()
                    vm.status = "offline"
                    vm.save()
                self.log_warning(f"Container {name} không còn trên Docker"
                                 + (" -> Offline" if self.data.get("mark_missing") else ""), vm)
