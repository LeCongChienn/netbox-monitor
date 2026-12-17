"""Custom script "Scan": tìm máy mới + cập nhật thông tin máy đã có, trong MỘT lần chạy.

Phạm vi: các Prefix chọn (bỏ trống = prefix Active gắn tag "discover") và/hoặc các Device / VM chọn.
Mỗi IP trả lời (ping / cổng TCP) được xếp vào một nhóm (xem netbox_monitor/scanhost.py):
  Managed  : IP đã gắn cho Device/VM trong NetBox -> TỰ cập nhật (SSH: OS, CPU/RAM/disk, interface, MAC, IP;
             SNMP: interface, tốc độ, serial). Chỉ thêm / điền chỗ trống, không xoá gì, có changelog.
  Ours     : chứng minh được là máy của mình (đăng nhập được bằng SSH key / SNMP v3 của mình, hoặc nằm trong
             IP Range gắn tag "managed") -> đưa vào trang duyệt (Monitor -> Scan & discovery -> Review), tick sẵn
  Unknown  : có trả lời nhưng không chứng minh được -> trang duyệt, không tick sẵn
  External : IP Range gắn tag "external" hoặc đã bị đánh dấu "bên ngoài" (nhớ theo IP + SSH host key) -> bỏ qua,
             không đăng nhập, không gửi credential
Máy mới KHÔNG được tạo tự động: chỉ tạo khi bấm Approve ở trang duyệt.
Mật khẩu SSH và community SNMP v2c chỉ được gửi tới máy Managed hoặc trong IP Range "managed".
IP đã có trong IPAM nhưng chưa gắn máy (vd. gateway) -> chỉ báo, không đưa vào hàng chờ.
Docker (qua docker-proxy, chỉ đọc) là hạ tầng của chính mình: container mới -> VM, container mất -> Offline.
"""
import asyncio
import ipaddress
import json
import os
import re
import socket
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from django.utils import timezone

from dcim.models import Device, DeviceRole, Platform, Site
from extras.models import Tag
from extras.scripts import BooleanVar, MultiObjectVar, ObjectVar, Script, StringVar
from ipam.models import IPAddress, Prefix
from virtualization.models import Cluster, VirtualMachine, VMInterface

from netbox_monitor import inventory, scanhost, sshprobe
from netbox_monitor.mapping import Resolver
from netbox_monitor.models import ScanCandidate, SnmpCredential, SshCredential
from netbox_monitor.probe import HAS_SNMP, icmp_ping, snmp_system, tcp_rtt
from netbox_monitor.snmpinv import snmp_inventory, sync_interfaces

DOCKER_URL = os.environ.get("MON_DOCKER_URL", "http://docker-proxy:2375")
TAG_DISCOVER, TAG_DISCOVERED = "discover", "discovered"
MAX_HOSTS = 4096          # prefix lớn hơn bị bỏ qua (Docker /16 -> dùng nguồn Docker)
TCP_SCAN_MAX = 256        # prefix lớn hơn /24 chỉ ping, không quét cổng (tránh quá lâu)
UPDATE_MAX = 200          # số máy đã có được cập nhật tối đa mỗi lần chạy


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


class Target:
    """Một phạm vi cần quét: Prefix trong IPAM, hoặc dải nhập tay (CIDR / a.b.c.d-e.f.g.h / một IP)."""

    def __init__(self, label, first, last, plen=None, prefix=None):
        self.label, self.prefix = label, prefix
        self.first, self.last = ipaddress.ip_address(first), ipaddress.ip_address(last)
        self.plen = plen                      # độ dài mask khi tạo IP Address (None = theo Prefix bao quanh / 32)
        self.site = prefix.scope if prefix is not None and isinstance(prefix.scope, Site) else None
        self.size = int(self.last) - int(self.first) + 1

    @property
    def cidrs(self):
        return [str(n) for n in ipaddress.summarize_address_range(self.first, self.last)]

    def hosts(self):
        cidrs = self.cidrs
        if len(cidrs) == 1:
            net = ipaddress.ip_network(cidrs[0])
            # đúng bằng một mạng con (Prefix / CIDR) -> bỏ địa chỉ mạng và broadcast
            if net.prefixlen < 31 and self.plen == net.prefixlen:
                return [str(h) for h in net.hosts()]
        return [str(ipaddress.ip_address(i)) for i in range(int(self.first), int(self.last) + 1)]

    @classmethod
    def from_prefix(cls, prefix):
        net = ipaddress.ip_network(str(prefix.prefix))
        return cls(str(net), net.network_address, net.broadcast_address, net.prefixlen, prefix)

    @classmethod
    def parse(cls, text):
        """'192.168.1.0/24, 10.0.0.10-10.0.0.50 10.0.0.5' -> ([Target], [lỗi])."""
        out, errors = [], []
        for tok in re.split(r"[,;\s]+", text or ""):
            if not tok:
                continue
            try:
                if "-" in tok:
                    a, b = tok.split("-", 1)
                    if "." not in b:                              # 10.0.0.10-50
                        b = a.rsplit(".", 1)[0] + "." + b
                    lo, hi = ipaddress.IPv4Address(a), ipaddress.IPv4Address(b)
                    if hi < lo:
                        raise ValueError("địa chỉ cuối nhỏ hơn địa chỉ đầu")
                    out.append(cls(tok, lo, hi))
                elif "/" in tok:
                    net = ipaddress.IPv4Network(tok, strict=False)
                    out.append(cls(str(net), net.network_address, net.broadcast_address, net.prefixlen))
                else:
                    ip = ipaddress.IPv4Address(tok)
                    out.append(cls(tok, ip, ip))
            except ValueError as exc:
                errors.append(f"{tok}: {exc}")
        return out, errors

    def attach_prefix(self):
        """Dải nhập tay: lấy Prefix nhỏ nhất trong IPAM chứa nó (site, VRF, độ dài mask) nếu có."""
        if self.prefix is not None:
            return
        best = None
        for p in Prefix.objects.filter(prefix__net_contains_or_equals=self.cidrs[0]):
            if best is None or p.prefix.prefixlen > best.prefix.prefixlen:
                best = p
        if best is not None and ipaddress.ip_address(self.last) in ipaddress.ip_network(str(best.prefix)):
            self.prefix = best
            self.plen = best.prefix.prefixlen
            self.site = best.scope if isinstance(best.scope, Site) else None


class NetworkDiscovery(Script):
    class Meta:
        name = "Scan: tìm máy mới & cập nhật thông tin máy"
        description = ("Quét prefix / máy chọn: máy đã có trong NetBox được cập nhật (SSH / SNMP), máy mới đưa vào "
                       "trang duyệt (Ours / Unknown), máy bên ngoài bị bỏ qua")
        commit_default = True
        scheduling_enabled = True
        job_timeout = 1800
        fieldsets = (
            ("Scope", ("networks", "prefixes", "devices", "virtual_machines")),
            ("What to do", ("find_new", "update_known", "sync_docker")),
            ("How to probe", ("ports", "ssh_credentials")),
            ("Suggestions for new hosts (can be changed when approving)", ("new_kind", "vm_cluster", "site")),
            ("Docker", ("docker_cluster", "mark_missing", "enable_monitoring")),
        )

    networks = StringVar(required=False, label="Networks / IPs",
                         description="Gõ thẳng dải cần quét, không cần tạo Prefix trước: 192.168.1.0/24, "
                                     "10.0.0.10-10.0.0.50 (hoặc 10.0.0.10-50), 10.0.0.5 · cách nhau bởi dấu phẩy")
    prefixes = MultiObjectVar(model=Prefix, required=False, label="Prefixes (IPAM)",
                              description='Prefix đã có trong IPAM. Bỏ trống cả 3 ô phạm vi = prefix Active gắn tag '
                                          '"discover"')
    devices = MultiObjectVar(model=Device, required=False, label="Devices",
                             description="Cập nhật thông tin các máy này (không cần nằm trong prefix đã chọn)")
    virtual_machines = MultiObjectVar(model=VirtualMachine, required=False, label="Virtual machines")
    find_new = BooleanVar(default=True, label="Find new hosts",
                          description="IP mới -> trang duyệt (không tự tạo máy)")
    update_known = BooleanVar(default=True, label="Update hosts already in NetBox",
                              description="SSH: OS, CPU/RAM/disk, interface, MAC, IP · SNMP: interface, tốc độ, serial. "
                                          "Chỉ thêm / điền chỗ trống, không xoá gì")
    sync_docker = BooleanVar(default=True, label="Sync Docker containers")
    ports = StringVar(required=False, default="22", label="TCP ports to probe",
                      description="Mặc định chỉ SSH (22). Thêm cổng khác nếu cần, vd. 22,80,443,3389")
    ssh_credentials = MultiObjectVar(model=SshCredential, required=False, label="SSH credentials",
                                     description="Máy lạ chỉ được thử credential dạng KEY; credential mật khẩu chỉ dùng "
                                                 "cho máy đã có / IP Range \"managed\". Máy đã có còn dùng credential "
                                                 "của tag job / hồ sơ của nó")
    new_kind = StringVar(required=False, default="auto", label="New host type",
                         description="auto (theo máy đã có cùng prefix) / device / vm")
    vm_cluster = ObjectVar(model=Cluster, required=False, label="Cluster for new VMs",
                           description="Khi tạo dạng VM mà không suy ra được cluster")
    site = ObjectVar(model=Site, required=False, label="Default site", description="Khi prefix không gắn site")
    docker_cluster = ObjectVar(model=Cluster, required=False, label="Docker cluster",
                               description="Bỏ trống = cluster có loại chứa chữ Docker")
    mark_missing = BooleanVar(default=True, label="Removed containers -> VM Offline")
    enable_monitoring = BooleanVar(default=False, label='Tag new containers "monitor"')

    # -------------------------------------------------------------------
    def run(self, data, commit):
        self.data = data
        self.now = timezone.now()
        self.stats = Counter()
        self.tag_discovered, _ = Tag.objects.get_or_create(
            slug=TAG_DISCOVERED, defaults={"name": TAG_DISCOVERED, "color": "2196f3",
                                           "description": "Tạo tự động bởi Scan"})
        self.tag_monitor = Tag.objects.filter(slug="monitor").first()
        self.ports = sorted({int(p) for p in re.split(r"[,; ]+", data.get("ports") or "") if p.isdigit()
                             and 0 < int(p) < 65536})
        bad = intercepted_ports(self.ports)
        if bad:
            self.log_warning(f"Cổng {bad} \"mở\" cả trên địa chỉ không tồn tại ({', '.join(CANARIES)}): có proxy / "
                             "antivirus / NAT chặn bắt kết nối trên đường đi -> bỏ các cổng này khi dò")
            self.ports = [p for p in self.ports if p not in bad]
        self.creds = list(data.get("ssh_credentials") or [])
        self.snmp_specs = [c.as_spec() for c in SnmpCredential.objects.order_by("name")]
        self.marks = scanhost.RangeMarks()
        external = ScanCandidate.objects.filter(status="external")
        self.external_ips = set(external.values_list("address", flat=True))
        self.external_keys = set(external.exclude(host_key="").values_list("host_key", flat=True))
        self.known_keys = sshprobe.known_keys()
        self.managed = {}                      # (model, pk) -> (obj, ip đã thấy sống, snmp spec đã trả lời)

        chosen = list(data.get("devices") or []) + list(data.get("virtual_machines") or [])
        targets, errors = Target.parse(data.get("networks"))
        for e in errors:
            self.log_failure(f"Networks / IPs: không hiểu '{e}' -> bỏ qua")
        for t in targets:
            t.attach_prefix()
        prefixes = list(data.get("prefixes") or [])
        if not prefixes and not chosen and not targets and not errors:
            prefixes = list(Prefix.objects.filter(tags__slug=TAG_DISCOVER, status="active"))
        targets = [Target.from_prefix(p) for p in prefixes] + targets
        if not targets and not chosen and not data.get("sync_docker"):
            self.log_failure('Chưa nhập dải mạng / chọn prefix / máy nào và chưa có prefix Active gắn tag "discover"')
            return "Status: NOTHING TO SCAN · gõ dải mạng vào ô Networks / IPs (vd. 192.168.1.0/24)"

        for target in targets:
            self.scan_prefix(target)
        for obj in chosen:
            self.managed.setdefault((obj._meta.model_name, obj.pk), (obj, None, None))
        if data.get("update_known"):
            self.update_hosts(list(self.managed.values()))
        if data.get("sync_docker"):
            self.sync_containers()

        s = self.stats
        pend = scanhost.candidate_counts()
        return "\n".join([
            "Mode: " + ("COMMIT (đã ghi vào NetBox)" if commit else "PREVIEW (chưa ghi, chọn Commit để áp dụng)"),
            f"Scope: {', '.join(t.label for t in targets) or 'không quét mạng'} · {len(chosen)} máy chọn · scanned {s['scanned']} IP · alive {s['alive']}",
            f"Managed (đã có trong NetBox): {s['managed']} thấy trong prefix"
            + (f" · cập nhật {s['updated']} máy, {s['changes']} thay đổi, {s['upd_fail']} lỗi"
               if data.get("update_known") else " · không cập nhật (đã tắt)"),
            f"New -> review list: {s['ours']} Ours · {s['unknown']} Unknown"
            + ("" if data.get("find_new") else " (đã tắt Find new hosts)"),
            f"Skipped: {s['external']} External · {s['in_ipam']} trong IPAM chưa gắn máy",
            f"In IPAM but no response: {s['ip_silent']}",
            f"Waiting for review (tổng): {pend['ours']} Ours · {pend['unknown']} Unknown",
            f"Docker: {s['ct_known']} running · {s['ct_stopped']} stopped · {s['ct_new']} new · "
            f"{s['ct_missing']} removed -> offline" if data.get("sync_docker") else "Docker: skipped",
        ])

    def _mlog(self, level, msg, obj=None):
        getattr(self, f"log_{level}")(msg, obj)

    # ------------------------------------------------------------------- quét prefix
    def scan_prefix(self, target):
        net, prefix = target.label, target.prefix
        if target.first.version != 4:
            self.log_info(f"Bỏ qua {net}: chỉ hỗ trợ IPv4", prefix)
            return
        if target.size > MAX_HOSTS:
            self.log_warning(f"Bỏ qua {net}: {target.size} địa chỉ (giới hạn {MAX_HOSTS}). Mạng Docker /16 được đồng "
                             "bộ bằng nguồn Docker", prefix)
            return
        hosts = target.hosts()
        ports = self.ports if len(hosts) <= TCP_SCAN_MAX else []
        self.log_info(f"Quét {net} ({len(hosts)} địa chỉ{', chỉ ping' if not ports else ''}"
                      f"{', thuộc prefix ' + str(prefix.prefix) if prefix is not None and str(prefix.prefix) != net else ''})",
                      prefix)
        wanted = set(hosts)
        known = {}
        for cidr in target.cidrs:
            for ip in IPAddress.objects.filter(address__net_host_contained=cidr).prefetch_related("assigned_object"):
                if str(ip.address.ip) in wanted:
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

        fresh = []
        for r in alive:
            ip = known.get(r["ip"])
            if ip is not None and ip.assigned_object is not None:
                host = getattr(ip.assigned_object, "parent_object", None) or ip.assigned_object
                self.stats["managed"] += 1
                self.managed.setdefault((host._meta.model_name, host.pk), (host, r["ip"], None))
                self.log_success(f"[MANAGED] {r['ip']} · {host} · {scanhost.describe(r)}", host)
                continue
            if ip is not None:
                # IP đã khai trong IPAM nhưng cố ý chưa gắn máy (vd. gateway NAT): không đưa vào hàng chờ
                self.stats["in_ipam"] += 1
                self.log_info(f"{r['ip']} đang sống, đã có trong IPAM nhưng chưa gắn máy: {scanhost.describe(r)}", ip)
                continue
            mark, rng = self.marks.mark(r["ip"])
            if mark == scanhost.TAG_EXTERNAL or r["ip"] in self.external_ips:
                self.stats["external"] += 1
                why = f'IP Range "{rng}" gắn tag external' if rng else "đã đánh dấu External"
                self.log_info(f"[EXTERNAL] {r['ip']} · {why} -> bỏ qua")
                continue
            r["range"] = rng
            fresh.append(r)

        if fresh and not self.data.get("find_new"):
            self.log_info(f"{net}: {len(fresh)} IP mới chưa có trong NetBox (Find new hosts đang tắt -> không xét)",
                          prefix)
            fresh = []
        if fresh:
            self.probe_new(fresh, target)

        alive_ips = {r["ip"] for r in alive}
        silent = 0
        for addr, ip in known.items():
            if addr not in alive_ips and ip.status == "active":
                silent += 1
                self.stats["ip_silent"] += 1
                self.log_warning(f"[NO RESPONSE] {addr} có trong IPAM ({ip.assigned_object or 'chưa gắn'}) nhưng không "
                                 "trả lời ping / cổng TCP (máy tắt hoặc firewall chặn)", ip)
        self.log_info(f"Kết quả {net}: {len(hosts)} địa chỉ · {len(alive)} alive · {len(fresh)} mới · "
                      f"{silent} trong IPAM không trả lời", prefix)

    def probe_new(self, fresh, target):
        """IP mới: host key (nhận ra máy External đã đổi IP) -> SNMP / SSH với credential được phép -> phân loại."""
        ssh_open = [r for r in fresh if 22 in r["ports"]]
        with ThreadPoolExecutor(max_workers=32) as pool:
            for r, (banner, hk) in zip(ssh_open, pool.map(
                    lambda r: (ssh_banner(r["ip"]), sshprobe.host_key(r["ip"])), ssh_open)):
                r["ssh_banner"], r["host_key"] = banner, (hk or {}).get("fingerprint", "")
        keep = []
        for r in fresh:
            if r.get("host_key") and r["host_key"] in self.external_keys:
                self.stats["external"] += 1
                self.log_info(f"[EXTERNAL] {r['ip']} · SSH host key {r['host_key']} trùng máy đã đánh dấu External "
                              "(máy đổi IP) -> bỏ qua")
                continue
            keep.append(r)
        fresh = keep
        if not fresh:
            return

        # SNMP: máy lạ chỉ thử v3 có xác thực; v2c (community gửi dạng rõ) chỉ cho IP Range "managed"
        if HAS_SNMP and self.snmp_specs:
            jobs = [(r["ip"], [s for s in self.snmp_specs if r["range"] or scanhost.secret_safe_snmp(s)])
                    for r in fresh]
            for r, (info, spec) in zip(fresh, asyncio.run(snmp_many(jobs))):
                r["snmp"], r["snmp_spec"] = info, spec
        self.login_new(fresh)

        kind, cluster = scanhost.kind_for_network(target.cidrs, self.data.get("new_kind"), self.data.get("vm_cluster"))
        site = target.site or self.data.get("site")
        for r in fresh:
            if r.get("ssh"):
                cat, reason = "ours", f"Đăng nhập SSH được bằng credential \"{r['ssh_cred_name']}\""
            elif r.get("snmp") and scanhost.secret_safe_snmp(r["snmp_spec"]):
                cat, reason = "ours", f"Trả lời SNMP v3 bằng credential \"{r['snmp_spec'].get('name')}\""
            elif r["range"]:
                cat, reason = "ours", f"Nằm trong IP Range \"{r['range']}\" (tag managed)"
            else:
                cat, reason = "unknown", "Có trả lời nhưng không đăng nhập được bằng credential của mình"
            self.stats[cat] += 1
            info = {"dns": r.get("dns", ""), "ping": r["ping"], "rtt": r.get("rtt"), "ports": r["ports"],
                    "ssh_banner": r.get("ssh_banner", ""), "ssh": scanhost.slim_ssh(r.get("ssh")),
                    "ssh_cred": r.get("ssh_cred"), "net": target.label, "plen": target.plen,
                    "snmp": {k: v for k, v in (r.get("snmp") or {}).items() if k in ("sysName", "sysDescr")} or None}
            cand, created = ScanCandidate.objects.update_or_create(address=r["ip"], defaults=dict(
                prefix=target.prefix, category=cat, reason=reason[:300], status="pending",
                name=scanhost.host_name(dict(info, ip=r["ip"])), kind=kind, cluster=cluster, site=site, info=info,
                host_key=r.get("host_key", ""), last_seen=self.now))
            label = "OURS" if cat == "ours" else "UNKNOWN"
            self.log_info(f"[{label}] {r['ip']} · {reason} · {scanhost.describe(dict(info, ip=r['ip']))} -> "
                          f"{'thêm vào' if created else 'cập nhật'} trang duyệt")

    def login_new(self, fresh):
        """Đăng nhập SSH (chỉ đọc) máy mới: credential KEY cho mọi máy, credential mật khẩu chỉ trong IP Range managed."""
        if not self.creds:
            return
        if not sshprobe.HAS_SSH:
            self.log_warning("Thiếu thư viện paramiko trong image: bỏ qua đăng nhập SSH")
            return
        specs = [(c, c.as_spec()) for c in self.creds]
        skipped_pw = 0

        def login(r):
            last = None
            for cred, spec in specs:
                if cred.port not in r["ports"] or not (r["range"] or scanhost.secret_safe_ssh(cred)):
                    continue
                res = sshprobe.poll(r["ip"], spec, self.known_keys.get((r["ip"], cred.port)))
                last = (cred, res)
                if res["data"] is not None or res["mismatch"]:
                    break
            return last

        for r in fresh:
            if not r["range"] and any(c.port in r["ports"] and not scanhost.secret_safe_ssh(c) for c in self.creds):
                skipped_pw += 1
        with ThreadPoolExecutor(max_workers=16) as pool:
            for r, last in zip(fresh, pool.map(login, fresh)):
                if last is None:
                    continue
                cred, res = last
                if res["mismatch"]:
                    sshprobe.remember(r["ip"], cred.port, res, self.now)
                    self.log_failure(f"[SECURITY] {r['ip']}:{cred.port} host key KHÔNG khớp khoá đã lưu "
                                     f"({res['mismatch']}) - có thể bị giả mạo / máy cài lại. Không đăng nhập")
                elif res["data"] is not None:
                    # chỉ ghi nhớ host key (TOFU) khi đăng nhập được = máy của mình
                    if sshprobe.remember(r["ip"], cred.port, res, self.now) == "new":
                        self.log_info(f"{r['ip']}:{cred.port} ghi nhớ host key {res['hostkey']['fingerprint']} (TOFU)")
                    r["ssh"], r["ssh_cred"], r["ssh_cred_name"] = res["data"], cred.pk, cred.name
                    self.stats["ssh_ok"] += 1
        if skipped_pw:
            self.log_info(f"{skipped_pw} máy mới ngoài IP Range \"managed\": không thử credential mật khẩu "
                          "(tránh gửi mật khẩu cho máy không rõ chủ) - dùng credential dạng key, hoặc gắn tag "
                          "managed cho IP Range của mình")

    # ------------------------------------------------------------------- cập nhật máy đã có
    def update_hosts(self, entries):
        if not entries:
            return
        if len(entries) > UPDATE_MAX:
            self.log_warning(f"{len(entries)} máy cần cập nhật, chỉ làm {UPDATE_MAX} máy đầu (chạy lại cho phần còn lại)")
            entries = entries[:UPDATE_MAX]
        self.log_info(f"━━ Cập nhật {len(entries)} máy đã có trong NetBox ━━")
        resolver = Resolver()
        jobs = []
        for obj, seen_ip, _ in entries:
            cfg = resolver.resolve(obj)
            address = cfg.address or seen_ip
            if not address:
                self.log_warning("[SKIPPED] Không có Primary IPv4 / Monitor address", obj)
                self.stats["upd_fail"] += 1
                continue
            ssh_specs = ([(None, cfg.ssh)] if cfg.ssh else []) + [(c, c.as_spec()) for c in self.creds]
            snmp_specs = ([cfg.snmp] if cfg.uses_snmp and cfg.snmp else []) + \
                [s for s in self.snmp_specs if not (cfg.uses_snmp and cfg.snmp and s.get("name") == cfg.snmp.get("name"))]
            jobs.append((obj, address, ssh_specs, snmp_specs if HAS_SNMP else []))

        def collect(job):
            obj, address, ssh_specs, snmp_specs = job
            out = {"ssh": None, "ssh_err": "", "snmp": None, "snmp_name": ""}
            for cred, spec in ssh_specs:
                port = int(spec.get("port") or 22)
                res = sshprobe.poll(address, spec, self.known_keys.get((address, port)))
                if res["mismatch"]:
                    out["ssh_err"] = f"host key KHÔNG khớp ({res['mismatch']}) - không đăng nhập"
                    break
                if res["data"] is not None:
                    out["ssh"], out["ssh_res"], out["ssh_port"] = res["data"], res, port
                    break
                out["ssh_err"] = res["error"]
            for spec in snmp_specs:
                inv = asyncio.run(snmp_inventory(address, spec))
                if inv is not None:
                    out["snmp"], out["snmp_name"] = inv, spec.get("name", "")
                    break
            return out

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(collect, jobs))
        for (obj, address, ssh_specs, snmp_specs), res in zip(jobs, results):
            changes, src = [], []
            try:
                if res["ssh"]:
                    sshprobe.remember(address, res["ssh_port"], res["ssh_res"], self.now)
                    changes += inventory.apply(obj, res["ssh"], scanhost.FULL_INVENTORY, self._mlog)
                    src.append(f"SSH {inventory.summary(res['ssh'])}")
                if res["snmp"]:
                    created, updated, matched = sync_interfaces(
                        obj, res["snmp"]["ifaces"], {"create_interfaces": True, "update_speed": True}, self._mlog)
                    changes += [f"+{created} interface"] * bool(created) + [f"{updated} tốc độ"] * bool(updated)
                    if isinstance(obj, Device) and res["snmp"].get("serial") and not obj.serial:
                        obj.refresh_from_db()
                        obj.snapshot()
                        obj.serial = res["snmp"]["serial"][:50]
                        obj.save()
                        changes.append(f"serial={obj.serial}")
                    src.append(f"SNMP {res['snmp_name']} · {matched} interface khớp")
            except Exception as exc:                 # một máy lỗi không làm hỏng cả lượt
                self.stats["upd_fail"] += 1
                self.log_failure(f"[FAILED] {address}: lỗi khi cập nhật NetBox: {exc}", obj)
                continue
            if not src:
                self.stats["upd_fail"] += 1
                why = res["ssh_err"] or ("chưa có SSH credential" if not ssh_specs else "")
                self.log_warning(f"[NO DATA] {address}: không đọc được qua SSH"
                                 f"{' (' + why + ')' if why else ''}"
                                 f"{' hay SNMP' if snmp_specs else ' (không có SNMP credential)'}", obj)
                continue
            self.stats["updated"] += 1
            self.stats["changes"] += len(changes)
            self.log_success(f"[UPDATED] {address} · {' · '.join(src)} · "
                             f"{len(changes)} thay đổi{': ' + '; '.join(map(str, changes[:8])) if changes else ''}", obj)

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
