"""Custom script (bản cũ, đã gộp vào "Scan" ở network_discovery.py): đồng bộ PHẦN CỨNG từ SNMP vào NetBox (giống Low-level discovery của Zabbix, nhưng có kiểm soát).

NetBox vẫn là nguồn sự thật: script chỉ chạy khi bạn bấm, bỏ chọn "Commit" để xem trước (dry-run).
  - Tạo Interface còn thiếu (Device) / VM interface (VM) theo ifTable, bỏ qua interface ảo rác của Windows
  - Cập nhật tốc độ interface (ifHighSpeed) nếu khác
  - Ghi Serial number của Device nếu đang trống (ENTITY-MIB, chassis)
  - Báo cáo sysDescr / sysName để đối chiếu Platform
Sau khi tạo interface, HealthCheck tự giám sát traffic / trạng thái của chúng ở lần chạy kế tiếp.
"""
import asyncio

from dcim.models import Device
from extras.scripts import BooleanVar, MultiObjectVar, Script
from virtualization.models import VirtualMachine

from netbox_monitor.mapping import Resolver
from netbox_monitor.probe import HAS_SNMP
from netbox_monitor.snmpinv import snmp_inventory, sync_interfaces


class SnmpDiscovery(Script):
    class Meta:
        name = "Discovery: đồng bộ phần cứng từ SNMP"
        description = "Tạo interface còn thiếu, cập nhật tốc độ, serial number theo SNMP (bỏ Commit để xem trước)"
        commit_default = False
        scheduling_enabled = True
        job_timeout = 300

    devices = MultiObjectVar(model=Device, required=False, label="Device")
    virtual_machines = MultiObjectVar(model=VirtualMachine, required=False, label="Virtual machine")
    create_interfaces = BooleanVar(default=True, label="Create missing interfaces")
    include_down = BooleanVar(default=False, label="Include interfaces that are down")
    update_speed = BooleanVar(default=True, label="Update interface speed")
    sync_serial = BooleanVar(default=True, label="Set serial number if empty")

    def run(self, data, commit):
        if not HAS_SNMP:
            self.log_failure("Chưa cài pysnmp trong image (local_requirements.txt)")
            return
        resolver = Resolver()
        hosts = list(data.get("devices") or []) + list(data.get("virtual_machines") or [])
        if not hosts:   # không chọn -> mọi host đang giám sát bằng SNMP (tag monitor hoặc hồ sơ tự đưa vào)
            hosts = [c.obj for c in resolver.monitored() if c.uses_snmp]
        summary = []
        for host in hosts:
            cfg = resolver.resolve(host)
            ip = cfg.address
            if not ip:
                self.log_warning("[SKIPPED] Không có Primary IPv4 / Monitor address", host)
                summary.append(f"{host}: SKIPPED · không có địa chỉ")
                continue
            inv = asyncio.run(snmp_inventory(ip, cfg.snmp))
            if inv is None:
                self.log_failure(f"[FAILED] {ip}: SNMP không phản hồi", host)
                summary.append(f"{host}: FAILED · {ip} SNMP không phản hồi")
                continue
            self.log_info(f"{inv['sysName']} · {inv['sysDescr'][:150]}", host)
            created, updated, matched = sync_interfaces(host, inv["ifaces"], data, self._mlog)
            serial = "—"
            if isinstance(host, Device):
                if data.get("sync_serial") and inv.get("serial") and not host.serial:
                    host.snapshot()
                    host.serial = inv["serial"][:50]
                    host.save()
                    self.log_success(f"Ghi serial number {host.serial}", host)
                serial = host.serial or inv.get("serial") or "không đọc được"
            self.log_success(f"[OK] {ip} · SNMP {cfg.snmp.get('name', '')} · interfaces: {matched} khớp NetBox, "
                             f"{created} tạo mới, {updated} cập nhật tốc độ · serial {serial}", host)
            summary.append(f"{host}: OK · {matched} khớp, +{created} interface, {updated} cập nhật")
        return "\n".join(["Mode: " + ("COMMIT" if commit else "PREVIEW (chưa ghi)"), f"Hosts: {len(hosts)}"]
                         + summary) if hosts else "Không có host nào dùng SNMP"

    def _mlog(self, level, msg, obj=None):
        getattr(self, f"log_{level}")(msg, obj)
