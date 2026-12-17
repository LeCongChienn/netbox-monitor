"""Đọc phần cứng qua SNMP (sysDescr/sysName, ifTable/ifXTable, serial chassis ENTITY-MIB) và đồng bộ interface.

Dùng chung cho script Scan (scripts/network_discovery.py) và script cũ "Discovery: đồng bộ phần cứng từ SNMP".
NetBox vẫn là nguồn sự thật: chỉ tạo interface còn thiếu, cập nhật tốc độ; không xoá gì.
"""
import re

from dcim.choices import InterfaceTypeChoices
from dcim.models import Device, Interface
from virtualization.models import VMInterface

from .probe import HAS_SNMP, snmp_auth, snmp_target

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


def sync_interfaces(host, ifaces, opts, log):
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
            if not opts.get("create_interfaces") or (not it["up"] and not opts.get("include_down")):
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
            log('success', f"Tạo interface {obj.name} ({it['descr']})", obj)
        elif is_dev and opts.get("update_speed") and speed_kbps and obj.speed != speed_kbps:
            obj.snapshot()
            obj.speed = speed_kbps
            obj.save()
            updated += 1
            log('info', f"Cập nhật tốc độ {obj.name}: {it['speed']} Mbps", obj)
    return created, updated, matched
