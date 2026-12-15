"""Custom script: đồng bộ PHẦN CỨNG từ SNMP vào NetBox (giống Low-level discovery của Zabbix, nhưng có kiểm soát).

NetBox vẫn là nguồn sự thật: script chỉ chạy khi bạn bấm, bỏ chọn "Commit" để xem trước (dry-run).
  - Tạo Interface còn thiếu (Device) / VM interface (VM) theo ifTable, bỏ qua interface ảo rác của Windows
  - Cập nhật tốc độ interface (ifHighSpeed) nếu khác
  - Ghi Serial number của Device nếu đang trống (ENTITY-MIB, chassis)
  - Báo cáo sysDescr / sysName để đối chiếu Platform
Sau khi tạo interface, HealthCheck tự giám sát traffic / trạng thái của chúng ở lần chạy kế tiếp.
"""
import asyncio
import os
import re

from dcim.choices import InterfaceTypeChoices
from dcim.models import Device, Interface
from extras.scripts import BooleanVar, MultiObjectVar, Script
from virtualization.models import VirtualMachine, VMInterface

from netbox_monitor.mapping import Resolver
from netbox_monitor.probe import HAS_SNMP, snmp_auth, snmp_target

if HAS_SNMP:
    from pysnmp.hlapi.v3arch.asyncio import ContextData, ObjectIdentity, ObjectType, SnmpEngine, get_cmd, walk_cmd
OID = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifType": "1.3.6.1.2.1.2.2.1.3",
    "ifMtu": "1.3.6.1.2.1.2.2.1.4",
    "ifOper": "1.3.6.1.2.1.2.2.1.8",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "entClass": "1.3.6.1.2.1.47.1.1.1.1.5",
    "entSerial": "1.3.6.1.2.1.47.1.1.1.1.11",
    "entModel": "1.3.6.1.2.1.47.1.1.1.1.13",
}
# ifType (IANA) -> loại interface NetBox
IF_TYPE = {
    6: InterfaceTypeChoices.TYPE_1GE_FIXED, 117: InterfaceTypeChoices.TYPE_1GE_FIXED,
    71: InterfaceTypeChoices.TYPE_80211AC, 24: InterfaceTypeChoices.TYPE_VIRTUAL,
    131: InterfaceTypeChoices.TYPE_VIRTUAL, 135: InterfaceTypeChoices.TYPE_VIRTUAL,
    53: InterfaceTypeChoices.TYPE_VIRTUAL, 161: InterfaceTypeChoices.TYPE_LAG,
}
USEFUL_TYPES = {6, 24, 53, 71, 117, 131, 135, 161}
# interface giả của Windows / driver lọc gói: bỏ qua
JUNK = re.compile(r"WFP|QoS Packet Scheduler|Filter|Miniport|Kernel Debug|Teredo|IP-HTTPS|6to4|Pseudo|"
                  r"Npcap|Native WiFi|Virtual WiFi|Hyper-V Virtual Switch Extension|LightWeight", re.I)
# veth của Docker sinh / mất theo container -> không đưa vào kho phần cứng
EPHEMERAL = re.compile(r"^veth[0-9a-f]+$", re.I)
WIN_NAME = re.compile(r"^(ethernet|wireless|loopback|tunnel|ppp|other)_\d+$", re.I)


def _missing(v):
    return v.__class__.__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView")


async def snmp_inventory(ip, spec):
    """spec = SNMP credential đã phân giải (v2c / v3) theo netbox_monitor.mapping."""
    engine = SnmpEngine()
    try:
        auth = snmp_auth(spec)
        target = await snmp_target(ip, spec)

        async def get(*oids):
            err, st, _, binds = await get_cmd(engine, auth, target, ContextData(),
                                              *[ObjectType(ObjectIdentity(o)) for o in oids], lookupMib=False)
            return {} if err or st else {str(n): v for n, v in binds if not _missing(v)}

        async def walk(base):
            out = {}
            async for err, st, _, binds in walk_cmd(engine, auth, target, ContextData(),
                                                    ObjectType(ObjectIdentity(base)), lexicographicMode=False,
                                                    lookupMib=False):
                if err or st:
                    break
                for n, v in binds:
                    out[str(n)[len(base) + 1:]] = v
            return out

        sysinfo = await get(OID["sysDescr"], OID["sysName"])
        if not sysinfo:
            return None
        data = {"sysDescr": str(sysinfo.get(OID["sysDescr"], "")), "sysName": str(sysinfo.get(OID["sysName"], ""))}
        cols = {k: await walk(OID[k]) for k in ("ifDescr", "ifType", "ifMtu", "ifOper", "ifName", "ifAlias",
                                                 "ifHighSpeed")}
        ifaces = []
        for idx, descr in cols["ifDescr"].items():
            name = str(cols["ifName"].get(idx) or descr)
            alias = str(cols["ifAlias"].get(idx) or "")
            if WIN_NAME.match(name):                      # Windows: tên kết nối nằm ở ifAlias ("Ethernet", "Wi-Fi")
                name = alias or str(descr)
            ifaces.append({
                "name": name[:64], "descr": str(descr), "type": int(cols["ifType"].get(idx, 1)),
                "mtu": int(cols["ifMtu"].get(idx, 0)) or None, "up": int(cols["ifOper"].get(idx, 2)) == 1,
                "speed": int(cols["ifHighSpeed"].get(idx, 0)) or None,
            })
        data["ifaces"] = ifaces
        ent_class = await walk(OID["entClass"])
        chassis = next((i for i, c in ent_class.items() if int(c) == 3), None)
        if chassis:
            ent = await get(f'{OID["entSerial"]}.{chassis}', f'{OID["entModel"]}.{chassis}')
            data["serial"] = str(ent.get(f'{OID["entSerial"]}.{chassis}', "")).strip()
            data["model"] = str(ent.get(f'{OID["entModel"]}.{chassis}', "")).strip()
        return data
    except Exception:
        return None
    finally:
        engine.close_dispatcher()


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
            created, updated, matched = self.sync_interfaces(host, inv["ifaces"], data)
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

    def sync_interfaces(self, host, ifaces, data):
        is_dev = isinstance(host, Device)
        model = Interface if is_dev else VMInterface
        existing = {i.name.lower(): i for i in (model.objects.filter(device=host) if is_dev
                                                 else model.objects.filter(virtual_machine=host))}
        created = updated = matched = 0
        seen = set()
        for it in ifaces:
            key = it["name"].lower()
            if (key in seen or it["type"] not in USEFUL_TYPES or JUNK.search(it["descr"]) or JUNK.search(it["name"])
                    or EPHEMERAL.match(it["name"])):
                continue
            seen.add(key)
            obj = existing.get(key) or existing.get(it["descr"].lower())
            speed_kbps = it["speed"] * 1000 if it["speed"] else None
            if obj is not None:
                matched += 1
            if obj is None:
                if not data.get("create_interfaces") or (not it["up"] and not data.get("include_down")):
                    continue
                kwargs = {"name": it["name"], "enabled": it["up"], "mtu": it["mtu"] if it["mtu"] and it["mtu"] < 65536 else None,
                          "description": it["descr"][:200] if it["descr"] != it["name"] else ""}
                if is_dev:
                    obj = Interface(device=host, type=IF_TYPE.get(it["type"], InterfaceTypeChoices.TYPE_OTHER),
                                    speed=speed_kbps, **kwargs)
                else:
                    obj = VMInterface(virtual_machine=host, **kwargs)
                obj.full_clean()
                obj.save()
                created += 1
                self.log_success(f"Tạo interface {obj.name} ({it['descr']})", obj)
            elif is_dev and data.get("update_speed") and speed_kbps and obj.speed != speed_kbps:
                obj.snapshot()
                obj.speed = speed_kbps
                obj.save()
                updated += 1
                self.log_info(f"Cập nhật tốc độ {obj.name}: {it['speed']} Mbps", obj)
        return created, updated, matched
