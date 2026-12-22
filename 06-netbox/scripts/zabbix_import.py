"""Custom script: nhập host từ Zabbix CÓ SẴN của công ty vào NetBox (chỉ đọc Zabbix). Logic ở netbox_monitor.zabbiximport.

Cần kết nối Zabbix (Monitor → Settings → Zabbix): URL + API token của user CHỈ ĐỌC (role User, quyền Read trên các
host group cần nhập). Bỏ "Commit" để xem trước: chạy thật rồi huỷ, NetBox không đổi gì.
"""
from extras.scripts import BooleanVar, ObjectVar, Script, StringVar
from dcim.models import Site
from virtualization.models import Cluster

from netbox_monitor import zabbix, zabbiximport


class ZabbixImport(Script):
    class Meta:
        name = "Zabbix: import hosts"
        description = ("Nhập host, IP, interface, phần cứng, OS, CPU/RAM/disk, hàng xóm LLDP từ Zabbix vào NetBox; "
                       "dựng Network map (bỏ Commit để xem trước)")
        commit_default = False
        scheduling_enabled = True
        job_timeout = 3600
        fieldsets = (
            ("Scope", ("groups", "exclude", "include_disabled")),
            ("What to do", ("create_new", "update_existing", "details", "snmp_credentials", "build_maps",
                            "run_scan")),
            ("Defaults for new hosts", ("site", "cluster")),
        )

    groups = StringVar(required=False, label="Host groups (regex)",
                       description="Chỉ nhập host thuộc host group khớp regex, vd ^(Linux|Network)|Site/HCM. "
                                   "Để trống = mọi host token đọc được")
    exclude = StringVar(required=False, label="Exclude (regex)", default="^Templates|Discovered hosts$",
                        description="Bỏ host có tên hoặc host group khớp regex")
    include_disabled = BooleanVar(default=False, label="Include disabled hosts",
                                  description="Host đang Disabled trên Zabbix -> Device status Offline")
    create_new = BooleanVar(default=True, label="Create new hosts",
                            description="Host chưa có trong NetBox -> tạo Device / VM (tag zabbix-import + discovered)")
    update_existing = BooleanVar(default=True, label="Update hosts already in NetBox",
                                 description="Nhận theo zabbix_hostid -> tên -> IP; chỉ điền chỗ trống, không xoá gì")
    details = BooleanVar(default=True, label="Interfaces, MAC, hardware & resources",
                         description="Interface mạng (item net.if.*), MAC, hãng/model/serial, vCPU/RAM/disk của VM")
    snmp_credentials = BooleanVar(default=False, label="Copy SNMP credentials from Zabbix",
                                  description="Community / SNMPv3 của host SNMP (giá trị chữ hoặc macro dạng Text) -> "
                                              "SNMP credentials của NetBox, để Scan đọc LLDP / bảng MAC nối cable")
    build_maps = BooleanVar(default=True, label="Build network map per site",
                            description="Tạo Network map cho site chưa có map, vẽ theo device + cable đang có")
    run_scan = BooleanVar(default=False, label="Run Scan on imported devices afterwards (cables)",
                          description="Xếp job Scan (LLDP/CDP, bảng MAC, phần cứng) cho các máy vừa nhập; cần SNMP / "
                                      "SSH credential. Chỉ khi Commit")
    site = ObjectVar(model=Site, required=False, label="Default site",
                     description="Khi host không thuộc host group Site/<tên>. Trống = site đầu tiên")
    cluster = ObjectVar(model=Cluster, required=False, label="Cluster for new VMs",
                        description="Khi không biết cluster (VMware VM tự lấy cluster của nó)")

    def run(self, data, commit):
        cfg = zabbix.config()
        if not cfg["enabled"]:
            self.log_failure("Chưa cấu hình kết nối Zabbix: Monitor → Settings → Zabbix (URL + API token, bật Enabled)")
            return "Status: NOT CONFIGURED · chưa cấu hình Zabbix · không nhập gì"
        opts = zabbiximport.SimpleNamespace(
            groups=(data.get("groups") or "").strip(), exclude=(data.get("exclude") or "").strip(),
            include_disabled=data.get("include_disabled"), create_new=data.get("create_new"),
            update_existing=data.get("update_existing"), details=data.get("details"),
            snmp_credentials=data.get("snmp_credentials"), build_maps=data.get("build_maps"),
            site=data.get("site"), cluster=data.get("cluster"))
        levels = {"success": self.log_success, "info": self.log_info, "warning": self.log_warning,
                  "failure": self.log_failure}

        def mlog(level, msg, obj=None):
            levels.get(level, self.log_info)(msg, obj)

        try:
            api = zabbix.ZabbixAPI()
            imp, zdata = zabbiximport.run(api, opts, mlog, getattr(self.request, "user", None))
        except Exception as exc:
            self.log_failure(f"Không đọc được Zabbix: {exc}")
            return f"Status: FAILED · Zabbix API lỗi ({exc}) · không nhập gì"
        st = imp.stats
        scan_msg = ""
        if data.get("run_scan"):
            scan_msg = self.queue_scan(imp, commit)
        devs = sum(1 for o, _ in imp.objects if o._meta.model_name == "device")
        return "\n".join(x for x in [
            "Mode: " + ("COMMIT (đã ghi vào NetBox)" if commit else "PREVIEW (chạy thử, NetBox không đổi)"),
            f"Zabbix {zdata.version} · hosts matched: {len(zdata.hosts)}",
            f"Created: {st['created']} · Updated: {st['updated']} · Skipped (exists): {st['skipped_existing']} · "
            f"Skipped (new): {st['skipped_new']} · Failed: {st['failed']}",
            f"Devices: {devs} · VMs: {len(imp.objects) - devs} · Interface/IP/MAC changes: {st['interface_changes']} · "
            f"Hardware: {st['hardware']} · Sites created: {st['site_created']}",
            f"Cables from LLDP/CDP: new {st['lldp_cable_new']} · existing {st['lldp_cable_ok']} · "
            f"conflict {st['lldp_cable_conflict']} · peer unknown {st['lldp_nb_unknown']}",
            f"SNMP credentials copied: {st['snmp_credentials']}" if opts.snmp_credentials else "",
            scan_msg,
        ] if x)

    def queue_scan(self, imp, commit):
        from django.contrib.contenttypes.models import ContentType  # noqa: F401
        from dcim.models import Device
        from extras.jobs import ScriptJob
        from extras.models import Script as ScriptModel
        pks = [o.pk for o, _ in imp.objects if isinstance(o, Device)]
        if not commit:
            return "Scan: không xếp (chế độ xem trước)"
        if not pks:
            return "Scan: không có Device nào để quét"
        sm = ScriptModel.objects.filter(module__file_path="network_discovery.py", name="NetworkDiscovery").first()
        if sm is None:
            self.log_warning("Không thấy script Scan (network_discovery.py)")
            return "Scan: không thấy script"
        job = ScriptJob.enqueue(
            instance=sm, name=sm.name, user=getattr(self.request, "user", None), request=self.request,
            job_timeout=sm.python_class.job_timeout, commit=True,
            data={"networks": "", "prefixes": None, "devices": Device.objects.filter(pk__in=pks),
                  "virtual_machines": None, "find_new": False, "auto_add": False, "update_known": True,
                  "sync_hardware": True, "sync_cables": True, "sync_virtualization": True, "check_access": False,
                  "ports": "22", "ssh_credentials": None, "new_kind": "auto", "vm_cluster": None, "site": None})
        self.log_success(f"Đã xếp job Scan #{job.pk} cho {len(pks)} device (nối cable LLDP / bảng MAC)")
        return f"Scan: job #{job.pk} queued for {len(pks)} devices"
