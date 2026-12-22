"""Custom script "Scan": tìm máy mới + cập nhật thông tin máy đã có, trong MỘT lần chạy.

Phạm vi: các Prefix chọn (bỏ trống = prefix Active gắn tag "discover") và/hoặc các Device / VM chọn.
Auto-add (mặc định bật): máy mới được TẠO NGAY trong NetBox (Device/VM, tên thật NetBIOS / SNMP / SSH / DNS, interface
+ MAC, IP Primary, platform, tag discovered); máy chưa chứng minh được là của mình còn gắn tag "scan-unverified" ->
các lần sau chỉ được thử SSH key / SNMP v3 (không gửi mật khẩu / community v2c) cho tới khi gỡ tag.
Kết nối: switch đọc được SNMP -> LLDP/CDP (switch ↔ switch) + bảng MAC (cổng có đúng 1 MAC ↔ máy có MAC đó) + bảng
ARP (MAC của mọi IP) -> Cable / MAC tự ghi vào NetBox.
Mỗi IP trả lời (ping / cổng TCP) được xếp vào một nhóm (xem netbox_monitor/scanhost.py):
  Managed  : IP đã gắn cho Device/VM trong NetBox -> TỰ cập nhật (netbox_monitor/netsync.py):
               phần cứng  : hãng + model -> Device type thật (thay loại tạm), serial (SNMP ENTITY-MIB / DMI qua SSH)
               interface  : tên, tốc độ, MAC; IP gắn vào đúng interface (SSH: ip addr · SNMP: ipAddrTable)
               cable      : hàng xóm LLDP / CDP (SNMP, lldpctl qua SSH) -> Cable giữa 2 interface đã có, đang trống
               cụm + VM   : máy ảo hoá Proxmox (pvesh) / KVM (virsh -r) / ESXi (vim-cmd) -> Cluster, VM, host của VM
             Chỉ thêm / điền chỗ trống, không xoá gì, có changelog.
  Ours     : chứng minh được là máy của mình (đăng nhập được bằng SSH key / SNMP v3 của mình, hoặc nằm trong
             IP Range gắn tag "managed") -> đưa vào trang duyệt (Monitor -> Scan & discovery -> Review), tick sẵn
  Unknown  : có trả lời nhưng không chứng minh được -> trang duyệt, không tick sẵn
  External : IP Range gắn tag "external" hoặc đã bị đánh dấu "bên ngoài" (nhớ theo IP + SSH host key) -> bỏ qua,
             không đăng nhập, không gửi credential
Máy mới KHÔNG được tạo tự động: chỉ tạo khi bấm Approve ở trang duyệt.
Mật khẩu SSH và community SNMP v2c chỉ được gửi tới máy Managed hoặc trong IP Range "managed".
IP đã có trong IPAM nhưng chưa gắn máy (vd. gateway) -> chỉ báo, không đưa vào hàng chờ.
Scan không đồng bộ Docker (container vẫn được HealthCheck giám sát qua docker-proxy như cũ).
Access check (netbox_monitor/access.py): với MỌI IP sống, bắt tay đúng giao thức SSH / SNMPv3 / Redfish / IPMI /
VMware / Proxmox / WinRM (không cần, không gửi credential) + kết quả đăng nhập SSH / SNMP thật -> mỗi máy một dòng
[ACCESS] cho biết CHẮC CHẮN cách nào dùng được và bước tiếp theo; tổng kết ở dòng "Access" của output.
"""
import asyncio
import ipaddress
import re
import socket
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from django.utils import timezone

from dcim.models import Device, Site
from extras.models import Tag
from extras.scripts import BooleanVar, MultiObjectVar, ObjectVar, Script, StringVar
from ipam.models import IPAddress, Prefix
from virtualization.models import Cluster, VirtualMachine

from netbox_monitor import access, inventory, netsync, scanhost, sshprobe
from netbox_monitor.mapping import Resolver
from netbox_monitor.models import ScanCandidate, SnmpCredential, SshCredential
from netbox_monitor.probe import HAS_SNMP, icmp_ping, snmp_system, tcp_rtt
from netbox_monitor.snmpinv import snmp_inventory, sync_interfaces

TAG_DISCOVER, TAG_DISCOVERED, TAG_UNVERIFIED = "discover", "discovered", "scan-unverified"
MAX_HOSTS = 4096          # prefix lớn hơn bị bỏ qua (chia nhỏ rồi quét)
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


PORT_TXT = {   # trạng thái cổng khi không nhận ra dịch vụ: đóng (chắc chắn) / bị chặn (không kết luận được)
    "SSH": {"closed": "SSH ✗ đóng (máy từ chối)", "filtered": "SSH ? bị chặn (firewall / không trả lời)"},
    "SNMP": {"closed": "SNMP ✗ đóng (máy từ chối)", "filtered": "SNMP ? không trả lời (firewall, hoặc agent chỉ v2c)"},
}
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
        description = ("Quét prefix / máy chọn: máy đã có trong NetBox được cập nhật phần cứng, interface, IP, cable "
                       "(LLDP/CDP), cụm + VM (SSH / SNMP); máy mới đưa vào trang duyệt; máy bên ngoài bị bỏ qua")
        commit_default = True
        scheduling_enabled = True
        job_timeout = 1800
        fieldsets = (
            ("Scope", ("networks", "prefixes", "devices", "virtual_machines")),
            ("What to do", ("find_new", "auto_add", "update_known", "sync_hardware", "sync_cables",
                            "sync_virtualization")),
            ("How to probe", ("check_access", "ports", "ssh_credentials")),
            ("Suggestions for new hosts (can be changed when approving)", ("new_kind", "vm_cluster", "site")),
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
                          description="Xét các IP sống chưa có trong NetBox")
    auto_add = BooleanVar(default=True, label="Add new hosts to NetBox automatically",
                          description="Tạo ngay Device/VM (tên thật, interface + MAC, IP, platform). Tắt = chỉ đưa vào "
                                      "trang duyệt để Approve tay. Máy chưa chứng minh là của mình gắn tag "
                                      "scan-unverified (không gửi mật khẩu tới máy đó cho tới khi gỡ tag)")
    update_known = BooleanVar(default=True, label="Update hosts already in NetBox",
                              description="OS, CPU/RAM/disk, interface, tốc độ, MAC, IP (SSH / SNMP). "
                                          "Chỉ thêm / điền chỗ trống, không xoá gì")
    sync_hardware = BooleanVar(default=True, label="Hardware: manufacturer, model, serial, CPU / RAM / disks",
                               description="Model đọc được (SNMP / DMI / Windows CIM) -> Device type thật thay cho loại "
                                           "tạm; điền serial; CPU, thanh RAM, ổ cứng, mainboard -> Inventory items. "
                                           "Cần đăng nhập được máy (SSH Linux / OpenSSH for Windows) hoặc SNMP")
    sync_cables = BooleanVar(default=True, label="Cables (LLDP / CDP, switch MAC table)",
                             description="Switch đọc được SNMP: LLDP/CDP -> cable switch ↔ switch; bảng MAC -> cable "
                                         "cổng switch ↔ máy (cổng có đúng 1 MAC); bảng ARP -> MAC cho mọi IP. Chỉ nối "
                                         "interface đang trống; cable sơ đồ mạng trên cổng tạm được chuyển sang cổng thật")
    sync_virtualization = BooleanVar(default=True, label="Clusters & VMs on hypervisors",
                                     description="Proxmox VE (pvesh) / KVM (virsh -r) / ESXi (vim-cmd) qua SSH: tạo "
                                                 "cụm, gắn host, tạo VM mới (tag discovered), điền vCPU / RAM / "
                                                 "trạng thái. VM không còn thấy -> chỉ báo")
    check_access = BooleanVar(default=True, label="Check access methods",
                              description="Với mỗi máy sống: thử thật SSH, SNMP (v3 engine), Redfish / IPMI (BMC), "
                                          "VMware, Proxmox, WinRM - không cần credential, không gửi mật khẩu - và báo "
                                          "chắc chắn máy nào dùng được cách nào (dòng [ACCESS])")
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

    # -------------------------------------------------------------------
    def run(self, data, commit):
        self.data = data
        self.now = timezone.now()
        self.stats = Counter()
        self.tag_discovered, _ = Tag.objects.get_or_create(
            slug=TAG_DISCOVERED, defaults={"name": TAG_DISCOVERED, "color": "2196f3",
                                           "description": "Tạo tự động bởi Scan"})
        self.tag_monitor = Tag.objects.filter(slug="monitor").first()
        self.tag_unverified, _ = Tag.objects.get_or_create(
            slug=TAG_UNVERIFIED, defaults={"name": TAG_UNVERIFIED, "color": "ff9800",
                                           "description": "Scan tự thêm nhưng chưa chứng minh là máy của mình: chỉ "
                                                          "dùng SSH key / SNMP v3. Gỡ tag khi đã xác nhận"})
        self.fdb_jobs, self.arp = [], {}       # (switch, fdb, uplinks) / {ip: mac} gom từ mọi máy đọc được SNMP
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
        self.access = {}                       # ip -> {"host": obj|None, "acc": {method: kết quả|None}, "login": {}}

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
        if not targets and not chosen:
            self.log_failure('Chưa nhập dải mạng / chọn prefix / máy nào và chưa có prefix Active gắn tag "discover"')
            return "Status: NOTHING TO SCAN · gõ dải mạng vào ô Networks / IPs (vd. 192.168.1.0/24)"

        for target in targets:
            self.scan_prefix(target)
        for obj in chosen:
            self.managed.setdefault((obj._meta.model_name, obj.pk), (obj, None, None))
        if data.get("update_known") or data.get("sync_hardware") or data.get("sync_cables") or \
                data.get("sync_virtualization"):
            self.update_hosts(list(self.managed.values()))
        if data.get("sync_cables") and (self.arp or self.fdb_jobs):
            self.apply_links()
        if data.get("check_access"):
            self.report_access()

        s = self.stats
        pend = scanhost.candidate_counts()
        return "\n".join([
            "Mode: " + ("COMMIT (đã ghi vào NetBox)" if commit else "PREVIEW (chưa ghi, chọn Commit để áp dụng)"),
            f"Scope: {', '.join(t.label for t in targets) or 'không quét mạng'} · {len(chosen)} máy chọn · scanned {s['scanned']} IP · alive {s['alive']}",
            f"Managed (đã có trong NetBox): {s['managed']} thấy trong prefix"
            + (f" · cập nhật {s['updated']} máy, {s['changes']} thay đổi, {s['upd_fail']} không đọc được, "
               f"{s['upd_nodata']} không có SSH/SNMP (máy trạm / bị chặn)"
               if data.get("update_known") else " · không cập nhật (đã tắt)"),
            (f"New hosts: {s['added']} added to NetBox" + (f" · {s['add_fail']} không thêm được (xem trang duyệt)"
                                                             if s['add_fail'] else "")
             if data.get("auto_add") else f"New -> review list: {s['ours']} Ours · {s['unknown']} Unknown")
            + ("" if data.get("find_new") else " (đã tắt Find new hosts)"),
            f"Skipped: {s['external']} External · {s['in_ipam']} trong IPAM chưa gắn máy",
            f"In IPAM but no response: {s['ip_silent']}",
            f"Hardware: {s['hw']} thay đổi (device type / serial)" if data.get("sync_hardware") else "Hardware: skipped",
            (f"Cables: {s['cable_new']} new (LLDP/CDP) · {s['cable_mac']} new (MAC table) · {s['cable_moved']} moved "
             f"from map placeholders · {s['cable_ok']} already correct · {s['cable_conflict']} conflict · neighbors not "
             f"in NetBox {s['nb_unknown']} · missing interface {s['nb_noif']} · MAC from ARP {s['arp_mac']} · switch "
             f"ports skipped: {s['fdb_multi']} nhiều MAC, {s['fdb_unknown']} MAC lạ"
             + ("" if self.fdb_jobs else " · chưa đọc được switch nào qua SNMP (cần SNMP credential cho switch)"))
            if data.get("sync_cables") else "Cables: skipped",
            (f"Virtualization: {s['cluster_new']} new cluster · VM {s['vm_new']} new · {s['vm_updated']} updated · "
             f"{s['vm_ok']} unchanged · {s['vm_missing']} not seen") if data.get("sync_virtualization")
            else "Virtualization: skipped",
            f"Waiting for review (tổng): {pend['ours']} Ours · {pend['unknown']} Unknown",
            self.access_line() if data.get("check_access") else "Access check: skipped",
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
            self.log_warning(f"Bỏ qua {net}: {target.size} địa chỉ (giới hạn {MAX_HOSTS}) - chia thành các dải nhỏ "
                             "hơn rồi quét", prefix)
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

        self.run_access([r["ip"] for r in alive])
        for r in alive:
            if r["ip"] in self.access:
                acc = self.access[r["ip"]]["acc"]
                r["access"] = {m: acc[m]["detail"] for m in access.METHODS if acc.get(m)}
                name, kind = access.identity(acc)
                mac = (acc.get("netbios") or {}).get("mac", "")
                if name or kind or mac:
                    r["ident"] = {"name": name, "kind": kind, "mac": mac}

        fresh = []
        for r in alive:
            ip = known.get(r["ip"])
            if ip is not None and ip.assigned_object is not None:
                host = getattr(ip.assigned_object, "parent_object", None) or ip.assigned_object
                self.stats["managed"] += 1
                self.managed.setdefault((host._meta.model_name, host.pk), (host, r["ip"], None))
                if r["ip"] in self.access:
                    self.access[r["ip"]]["host"] = host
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
                    "access": r.get("access") or {}, "ident": r.get("ident") or {},
                    "snmp": {k: v for k, v in (r.get("snmp") or {}).items() if k in ("sysName", "sysDescr")} or None}
            cand, created = ScanCandidate.objects.update_or_create(address=r["ip"], defaults=dict(
                prefix=target.prefix, category=cat, reason=reason[:300], status="pending",
                name=scanhost.host_name(dict(info, ip=r["ip"])), kind=kind, cluster=cluster, site=site, info=info,
                host_key=r.get("host_key", ""), last_seen=self.now))
            if r["ip"] in self.access:
                self.access[r["ip"]]["login"] = {
                    "ssh_ok": bool(r.get("ssh")), "ssh": r.get("ssh_cred_name") or "",
                    "ssh_err": self.ssh_why(r),
                    "snmp_ok": bool(r.get("snmp")), "snmp": (r.get("snmp_spec") or {}).get("name", "")}
            label = "OURS" if cat == "ours" else "UNKNOWN"
            if self.data.get("auto_add"):
                self.add_host(cand, cat, r, info)
                continue
            self.log_info(f"[{label}] {r['ip']} · {reason} · {scanhost.describe(dict(info, ip=r['ip']))} -> "
                          f"{'thêm vào' if created else 'cập nhật'} trang duyệt")

    def add_host(self, cand, cat, r, info):
        """Tạo Device/VM ngay; lỗi (trùng tên, thiếu site...) -> để lại ở trang duyệt."""
        try:
            obj = scanhost.create_host(cand, log=self._mlog)
        except scanhost.ApproveError as exc:
            self.stats["add_fail"] += 1
            self.log_warning(f"[NOT ADDED] {r['ip']} · {exc} -> để ở trang duyệt")
            return
        if cat != "ours":
            obj.tags.add(self.tag_unverified)
        cand.delete()
        self.stats["added"] += 1
        self.managed.setdefault((obj._meta.model_name, obj.pk), (obj, r["ip"], None))
        if r["ip"] in self.access:
            self.access[r["ip"]]["host"] = obj
        self.log_success(f"[ADDED] {r['ip']} · {obj._meta.verbose_name} {obj.name} · "
                         f"{scanhost.describe(dict(info, ip=r['ip']))}"
                         f"{'' if cat == 'ours' else ' · tag scan-unverified'}", obj)

    def ssh_why(self, r):
        """Lý do CHƯA đăng nhập SSH được máy mới - nói đúng sự thật: chưa thử hay đã thử mà hỏng."""
        if r.get("ssh"):
            return ""
        if not self.creds:
            return "chưa chọn SSH credential nào trong form"
        if "ssh_err" in r:
            return f"đã thử: {r['ssh_err'] or 'bị từ chối'}"
        if not r["range"] and all(not scanhost.secret_safe_ssh(c) for c in self.creds if c.port in r["ports"]):
            return "chỉ có credential mật khẩu - không gửi cho máy lạ (dùng key hoặc IP Range managed)"
        return "không có credential cho cổng SSH đang mở"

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
                r["ssh_err"] = res["error"] or ""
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
            if obj.tags.filter(slug=TAG_UNVERIFIED).exists() and self.marks.mark(address)[0] != scanhost.TAG_MANAGED:
                # máy Scan tự thêm, chưa xác nhận: không gửi mật khẩu SSH / community v2c
                ssh_specs = [(c, sp) for c, sp in ssh_specs if sp.get("auth") in ("key_file", "private_key")]
                snmp_specs = [sp for sp in snmp_specs if scanhost.secret_safe_snmp(sp)]
            jobs.append((obj, address, ssh_specs, snmp_specs if HAS_SNMP else []))

        self.run_access([address for _, address, _, _ in jobs])
        for obj, address, _, _ in jobs:
            if address in self.access:
                self.access[address]["host"] = obj
        extra = bool(self.data.get("sync_cables") or self.data.get("sync_virtualization")
                     or self.data.get("sync_hardware"))
        full = bool(self.data.get("sync_cables") or self.data.get("update_known"))
        upd = bool(self.data.get("update_known"))

        def collect(job):
            obj, address, ssh_specs, snmp_specs = job
            out = {"ssh": None, "ssh_err": "", "snmp": None, "snmp_name": ""}
            for cred, spec in ssh_specs:
                port = int(spec.get("port") or 22)
                res = sshprobe.poll(address, spec, self.known_keys.get((address, port)), extra=extra)
                if res["mismatch"]:
                    out["ssh_err"] = f"host key KHÔNG khớp ({res['mismatch']}) - không đăng nhập"
                    break
                if res["data"] is not None:
                    out["ssh"], out["ssh_res"], out["ssh_port"] = res["data"], res, port
                    break
                out["ssh_err"] = res["error"]
            for spec in snmp_specs:
                inv = asyncio.run(snmp_inventory(address, spec, full=full))
                if inv is not None:
                    out["snmp"], out["snmp_name"] = inv, spec.get("name", "")
                    break
            return out

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(collect, jobs))
        for (obj, address, ssh_specs, snmp_specs), res in zip(jobs, results):
            if address in self.access:
                self.access[address]["login"] = {
                    "ssh_ok": bool(res["ssh"]), "ssh_err": res["ssh_err"] or ("chưa có SSH credential" if not ssh_specs
                                                                              else ""),
                    "snmp_ok": bool(res["snmp"]), "snmp": res["snmp_name"], "snmp_tried": bool(snmp_specs)}
            changes, src = [], []
            try:
                ssh_inv = (res["ssh"] or {}).get("inventory") or {}
                snmp = res["snmp"] or {}
                if res["ssh"]:
                    sshprobe.remember(address, res["ssh_port"], res["ssh_res"], self.now)
                    if upd:
                        changes += inventory.apply(obj, res["ssh"], scanhost.FULL_INVENTORY, self._mlog)
                    src.append(f"SSH {inventory.summary(res['ssh'])}")
                if snmp:
                    matched = 0
                    if upd:
                        created, updated, matched = sync_interfaces(
                            obj, snmp["ifaces"], {"create_interfaces": True, "update_speed": True}, self._mlog)
                        changes += [f"+{created} interface"] * bool(created) + [f"{updated} tốc độ"] * bool(updated)
                        changes += netsync.apply_snmp_addresses(obj, snmp["ifaces"], snmp.get("addresses") or {},
                                                                self._mlog)
                    src.append(f"SNMP {res['snmp_name']} · {matched} interface khớp")
                if self.data.get("sync_hardware") and isinstance(obj, Device):
                    # SNMP (thiết bị mạng) ưu tiên, không có thì DMI qua SSH (máy chủ)
                    hw = netsync.apply_hardware(obj, snmp.get("vendor") or ssh_inv.get("vendor"),
                                                snmp.get("model") or ssh_inv.get("model"),
                                                snmp.get("serial") or ssh_inv.get("serial"), self._mlog)
                    hw += netsync.apply_components(obj, ssh_inv.get("components"), self._mlog)
                    self.stats["hw"] += len(hw)
                    changes += hw
                if self.data.get("sync_cables"):
                    nbs = (snmp.get("neighbors") or []) + (ssh_inv.get("lldp") or [])
                    changes += netsync.apply_neighbors(obj, nbs, self._mlog, self.stats)
                    self.arp.update(snmp.get("arp") or {})
                    if snmp.get("fdb"):
                        self.fdb_jobs.append((obj, snmp["fdb"], [n["local"] for n in nbs]))
                        src.append(f"bảng MAC {len(snmp['fdb'])} mục")
                if self.data.get("sync_virtualization") and ssh_inv.get("virt"):
                    changes += netsync.apply_virtualization(obj, ssh_inv["virt"], self._mlog, self.stats)
            except Exception as exc:                 # một máy lỗi không làm hỏng cả lượt
                self.stats["upd_fail"] += 1
                self.log_failure(f"[FAILED] {address}: lỗi khi cập nhật NetBox: {exc}", obj)
                continue
            if not src and address in self.access and self.access[address]["acc"].get("netbios"):
                nb = self.access[address]["acc"]["netbios"]
                itf = getattr(getattr(obj, "primary_ip4", None), "assigned_object", None)
                if nb.get("mac") and itf is not None and netsync._set_mac(itf, nb["mac"], self._mlog, "NetBIOS"):
                    changes.append(f"MAC {nb['mac']}")
                src.append(f"NetBIOS {nb['name']}")
            acc = (self.access.get(address) or {}).get("acc") or {}
            if not src and acc and not acc.get("ssh") and not acc.get("snmp"):
                # máy không chạy SSH / SNMP (máy trạm, điện thoại...) hoặc bị firewall chặn: không phải lỗi
                self.stats["upd_nodata"] += 1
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

    def apply_links(self):
        """Sau khi đọc hết switch / router: ARP -> MAC cho mọi IP, rồi bảng MAC -> cable cổng switch ↔ máy."""
        self.log_info(f"━━ Kết nối theo bảng ARP ({len(self.arp)} IP) và bảng MAC ({len(self.fdb_jobs)} switch) ━━")
        try:
            netsync.apply_arp(self.arp, self._mlog, self.stats)
            for switch, fdb, uplinks in self.fdb_jobs:
                netsync.apply_fdb(switch, fdb, uplinks, self._mlog, self.stats)
        except Exception as exc:
            self.log_failure(f"[FAILED] ghi kết nối theo bảng MAC / ARP: {exc}")

    # ------------------------------------------------------------------- access check
    def run_access(self, ips):
        """Bắt tay từng giao thức với các IP chưa kiểm tra (song song theo IP)."""
        todo = [ip for ip in dict.fromkeys(ips) if ip and ip not in self.access]
        if not todo or not self.data.get("check_access"):
            return
        with ThreadPoolExecutor(max_workers=32) as pool:
            for ip, acc in zip(todo, pool.map(access.check, todo)):
                self.access[ip] = {"host": None, "acc": acc, "login": {}}

    def report_access(self):
        if not self.access:
            return
        self.log_info(f"━━ Access check: {len(self.access)} máy (thử thật từng giao thức, không gửi credential) ━━")
        for ip in sorted(self.access, key=lambda a: ipaddress.ip_address(a)):
            e = self.access[ip]
            acc, login = e["acc"], e["login"]
            bits = []
            for m in access.METHODS:
                v = acc.get(m)
                if m == "ssh":
                    if login.get("ssh_ok"):
                        bits.append(f"SSH ✓ đăng nhập được{' (' + login['ssh'] + ')' if login.get('ssh') else ''}")
                    elif v:
                        why = login.get("ssh_err") or ("chưa thử credential" if not login else "credential không hợp lệ")
                        bits.append(f"SSH mở ({v['detail']}) · đăng nhập ✗ {why}")
                    else:
                        bits.append(PORT_TXT["SSH"].get(acc.get("_ssh_port"), "SSH ✗"))
                elif m == "snmp":
                    if login.get("snmp_ok"):
                        bits.append(f"SNMP ✓ đọc được ({login.get('snmp') or 'credential'})")
                    elif v:
                        bits.append(f"SNMP có agent ({v['detail']}) · đọc ✗ chưa có credential đúng")
                    else:
                        bits.append(PORT_TXT["SNMP"].get(acc.get("_snmp_port"), "SNMP ✗"))
                elif v:
                    bits.append(f"{access.LABELS[m]} ✓ {v['detail']}")
            usable = login.get("ssh_ok") or login.get("snmp_ok")
            for m in access.METHODS:
                if acc.get(m):
                    self.stats[f"acc_{m}"] += 1
            self.stats["acc_ssh_login"] += bool(login.get("ssh_ok"))
            self.stats["acc_snmp_read"] += bool(login.get("snmp_ok"))
            self.stats["acc_usable" if usable else "acc_none"] += 1
            tips = access.next_steps(acc, login)
            name, kind = access.identity(acc)
            who = " · ".join(x for x in (str(e["host"]) if e["host"] else "", name and f"tên {name}", kind) if x)
            self.stats["acc_named"] += bool(name)
            msg = f"[ACCESS] {ip}{' · ' + who if who else ''} · " + " · ".join(bits)
            if tips:
                msg += " → " + "; ".join(tips)
            level = self.log_success if usable else self.log_warning if any(acc.get(m) for m in access.MANAGEMENT) \
                else self.log_info
            level(msg, e["host"])

    def access_line(self):
        s = self.stats
        n = len(self.access)
        if not n:
            return "Access check: không có máy nào sống"
        return (f"Access ({n} máy): đọc được dữ liệu {s['acc_usable']} · SSH đăng nhập {s['acc_ssh_login']}/"
                f"{s['acc_ssh']} mở · SNMP đọc {s['acc_snmp_read']}/{s['acc_snmp']} có agent v3 · Redfish "
                f"{s['acc_redfish']} · IPMI {s['acc_ipmi']} · VMware {s['acc_vmware']} · Proxmox {s['acc_proxmox']} · "
                f"WinRM {s['acc_winrm']} · có tên (NetBIOS / mDNS) {s['acc_named']} · Web {s['acc_web']} · RDP "
                f"{s['acc_rdp']} · SMB {s['acc_smb']}")
