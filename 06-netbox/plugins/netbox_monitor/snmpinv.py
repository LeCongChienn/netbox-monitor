"""Đọc phần cứng qua SNMP (sysDescr/sysName/sysObjectID, ifTable/ifXTable, serial + model chassis ENTITY-MIB) và
đồng bộ interface. full=True (Scan) đọc thêm MAC (ifPhysAddress), IP (ipAddrTable), hàng xóm LLDP-MIB / CISCO-CDP-MIB,
bảng MAC của switch (Q-BRIDGE / BRIDGE-MIB, Cisco đọc theo từng VLAN) -> máy nào cắm cổng nào, bảng ARP
(ipNetToMediaTable của router / switch L3) -> MAC của mọi IP.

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
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "ifPhys": "1.3.6.1.2.1.2.2.1.6",
    "ipAdIfIndex": "1.3.6.1.2.1.4.20.1.2",
    "ipAdMask": "1.3.6.1.2.1.4.20.1.3",
    "lldpLocPortId": "1.0.8802.1.1.2.1.3.7.1.3",
    "lldpLocPortDesc": "1.0.8802.1.1.2.1.3.7.1.4",
    "lldpRemPortId": "1.0.8802.1.1.2.1.4.1.1.7",
    "lldpRemPortDesc": "1.0.8802.1.1.2.1.4.1.1.8",
    "lldpRemSysName": "1.0.8802.1.1.2.1.4.1.1.9",
    "cdpDeviceId": "1.3.6.1.4.1.9.9.23.1.2.1.1.6",
    "cdpDevicePort": "1.3.6.1.4.1.9.9.23.1.2.1.1.7",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifType": "1.3.6.1.2.1.2.2.1.3",
    "ifMtu": "1.3.6.1.2.1.2.2.1.4",
    "ifOper": "1.3.6.1.2.1.2.2.1.8",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "dot1dBasePortIfIndex": "1.3.6.1.2.1.17.1.4.1.2",
    "dot1dTpFdbPort": "1.3.6.1.2.1.17.4.3.1.2",
    "dot1dTpFdbStatus": "1.3.6.1.2.1.17.4.3.1.3",
    "dot1qTpFdbPort": "1.3.6.1.2.1.17.7.1.2.2.1.2",
    "dot1qTpFdbStatus": "1.3.6.1.2.1.17.7.1.2.2.1.3",
    "vtpVlanState": "1.3.6.1.4.1.9.9.46.1.3.1.1.2",
    "ipNetToMediaPhysAddress": "1.3.6.1.2.1.4.22.1.2",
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


# số doanh nghiệp IANA trong sysObjectID -> tên hãng (Manufacturer)
ENTERPRISE = {9: 'Cisco', 2636: 'Juniper', 30065: 'Arista', 14988: 'MikroTik', 12356: 'Fortinet', 25461: 'Palo Alto Networks',
              11: 'HPE', 47196: 'HPE Aruba', 14823: 'Aruba', 674: 'Dell', 6027: 'Dell', 2011: 'Huawei', 25506: 'H3C',
              6876: 'VMware', 311: 'Microsoft', 4526: 'Netgear', 41112: 'Ubiquiti', 3375: 'F5', 2620: 'Check Point',
              1588: 'Brocade', 1916: 'Extreme Networks', 6486: 'Nokia', 171: 'D-Link', 11863: 'TP-Link', 3902: 'ZTE',
              8072: '', 2021: '', 99: ''}       # net-snmp / UCD: hệ điều hành, không phải hãng phần cứng


def vendor_from_oid(oid):
    m = re.match(r'^\.?1\.3\.6\.1\.4\.1\.(\d+)', str(oid or ''))
    return ENTERPRISE.get(int(m.group(1)), '') if m else ''


def _txt(v):
    """OctetString -> chữ; chuỗi byte không in được 6 byte -> MAC; còn lại prettyPrint."""
    try:
        raw = bytes(v.asOctets())
    except Exception:
        return str(v.prettyPrint() if hasattr(v, 'prettyPrint') else v).strip()
    if raw and all(32 <= b < 127 for b in raw.rstrip(b'\x00')):
        return raw.rstrip(b'\x00').decode('ascii').strip()
    if len(raw) == 6:
        return ':'.join(f'{b:02X}' for b in raw)
    return raw.hex()


def lldp_neighbors(loc_id, loc_desc, rem_name, rem_port, rem_pdesc, ifname_by_idx):
    """Bảng LLDP đã walk (index -> chữ) -> [{'local', 'name', 'port', 'port_descr', 'proto'}].
    Index bảng remote = timeMark.localPortNum.remIndex; cổng local lấy lldpLocPortId (thường là ifName), không có
    thì mô tả, rồi tới ifName theo localPortNum (= ifIndex trên đa số thiết bị)."""
    out = []
    for idx, name in rem_name.items():
        parts = idx.split('.')
        if len(parts) < 3:
            continue
        lport = parts[1]
        local = loc_id.get(lport) or ''
        if not local or re.fullmatch(r'([0-9A-F]{2}:){5}[0-9A-F]{2}|\d+', local):
            local = ifname_by_idx.get(lport) or loc_desc.get(lport) or local
        out.append({'local': local, 'name': name, 'port': rem_port.get(idx, ''), 'port_descr': rem_pdesc.get(idx, ''),
                    'proto': 'lldp'})
    return [n for n in out if n['local'] and n['name']]


def cdp_neighbors(dev_id, dev_port, ifname_by_idx):
    """Bảng CDP (index ifIndex.devIndex) -> cùng dạng với lldp_neighbors. Device ID 'SW01(FOC123)' -> 'SW01'."""
    out = []
    for idx, name in dev_id.items():
        local = ifname_by_idx.get(idx.split('.')[0], '')
        name = re.sub(r'\(.*\)$', '', name).strip()
        if local and name:
            out.append({'local': local, 'name': name, 'port': dev_port.get(idx, ''), 'port_descr': '', 'proto': 'cdp'})
    return out


def snmp_addresses(ad_ifindex, ad_mask, ifname_by_idx):
    """ipAddrTable -> {ifName: ['a.b.c.d/len']} (bỏ loopback 127.x, 0.0.0.0)."""
    import ipaddress
    out = {}
    for ip, ifidx in ad_ifindex.items():
        name = ifname_by_idx.get(str(ifidx))
        if not name or ip.startswith('127.') or ip == '0.0.0.0':
            continue
        try:
            plen = ipaddress.IPv4Network(f'0.0.0.0/{ad_mask.get(ip, "255.255.255.255")}').prefixlen
        except ValueError:
            plen = 32
        out.setdefault(name, []).append(f'{ip}/{plen}')
    return out


MAC_RE = re.compile(r"([0-9A-F]{2}:){5}[0-9A-F]{2}")
FDB_LEARNED = 3          # dot1dTpFdbStatus / dot1qTpFdbStatus: learned (bỏ self / mgmt / other)
MAX_VLANS = 64


def _mac_from_index(idx):
    parts = idx.split(".")[-6:]
    if len(parts) != 6 or not all(p.isdigit() and int(p) < 256 for p in parts):
        return ""
    return ":".join(f"{int(p):02X}" for p in parts)


def fdb_entries(port_by_idx, status_by_idx, base_if, ifname_by_idx):
    """Bảng MAC (index ...mac6 -> bridge port) -> [{'mac', 'port'(tên interface)}], chỉ mục learned."""
    out, seen = [], set()
    for idx, bport in port_by_idx.items():
        st = status_by_idx.get(idx)
        if st is not None and int(st) != FDB_LEARNED:
            continue
        mac = _mac_from_index(idx)
        port = ifname_by_idx.get(str(base_if.get(str(int(bport)), "")))
        if not mac or not port or (mac, port) in seen:
            continue
        seen.add((mac, port))
        out.append({"mac": mac, "port": port})
    return out


def arp_table(phys_by_idx):
    """ipNetToMediaPhysAddress (index ifIndex.a.b.c.d -> MAC) -> {ip: mac}."""
    out = {}
    for idx, mac in phys_by_idx.items():
        parts = idx.split(".")
        if len(parts) >= 5 and MAC_RE.fullmatch(mac or "") and mac not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            out[".".join(parts[-4:])] = mac
    return out


def _missing(v):
    return v.__class__.__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView")


async def snmp_inventory(ip, spec, full=False):
    """spec = SNMP credential đã phân giải (v2c / v3) theo netbox_monitor.mapping. full: thêm MAC / IP / LLDP / CDP."""
    engine = SnmpEngine()
    try:
        auth = snmp_auth(spec)
        target = await snmp_target(ip, spec)

        async def get(*oids):
            err, st, _, binds = await get_cmd(engine, auth, target, ContextData(),
                                              *[ObjectType(ObjectIdentity(o)) for o in oids], lookupMib=False)
            return {} if err or st else {str(n): v for n, v in binds if not _missing(v)}

        async def walk(base, auth_=None, ctx=None):
            out = {}
            async for err, st, _, binds in walk_cmd(engine, auth_ or auth, target, ctx or ContextData(),
                                                    ObjectType(ObjectIdentity(base)), lexicographicMode=False,
                                                    lookupMib=False):
                if err or st:
                    break
                for n, v in binds:
                    out[str(n)[len(base) + 1:]] = v
            return out

        sysinfo = await get(OID["sysDescr"], OID["sysName"], OID["sysObjectID"])
        if not sysinfo:
            return None
        data = {"sysDescr": str(sysinfo.get(OID["sysDescr"], "")), "sysName": str(sysinfo.get(OID["sysName"], "")),
                "vendor": vendor_from_oid(sysinfo.get(OID["sysObjectID"], ""))}
        cols = {k: await walk(OID[k]) for k in ("ifDescr", "ifType", "ifMtu", "ifOper", "ifName", "ifAlias",
                                                 "ifHighSpeed")}
        phys = await walk(OID["ifPhys"]) if full else {}
        ifaces = []
        for idx, descr in cols["ifDescr"].items():
            name = str(cols["ifName"].get(idx) or descr)
            alias = str(cols["ifAlias"].get(idx) or "")
            if WIN_NAME.match(name):                      # Windows: tên kết nối nằm ở ifAlias ("Ethernet", "Wi-Fi")
                name = alias or str(descr)
            ifaces.append({
                "name": name[:64], "descr": str(descr), "type": int(cols["ifType"].get(idx, 1)),
                "mtu": int(cols["ifMtu"].get(idx, 0)) or None, "up": int(cols["ifOper"].get(idx, 2)) == 1,
                "speed": int(cols["ifHighSpeed"].get(idx, 0)) or None, "idx": idx,
                "mac": (lambda m: m if re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", m) and m != "00:00:00:00:00:00"
                        else "")(_txt(phys[idx])) if idx in phys else "",
            })
        data["ifaces"] = ifaces
        if full:
            names = {i["idx"]: i["name"] for i in ifaces}
            txt = lambda d: {k: _txt(v) for k, v in d.items()}
            data["addresses"] = snmp_addresses(
                {k: int(v) for k, v in (await walk(OID["ipAdIfIndex"])).items()},
                {k: v.prettyPrint() for k, v in (await walk(OID["ipAdMask"])).items()}, names)
            data["neighbors"] = lldp_neighbors(
                txt(await walk(OID["lldpLocPortId"])), txt(await walk(OID["lldpLocPortDesc"])),
                txt(await walk(OID["lldpRemSysName"])), txt(await walk(OID["lldpRemPortId"])),
                txt(await walk(OID["lldpRemPortDesc"])), names)
            if not data["neighbors"]:
                data["neighbors"] = cdp_neighbors(txt(await walk(OID["cdpDeviceId"])),
                                                  txt(await walk(OID["cdpDevicePort"])), names)
            data["arp"] = arp_table(txt(await walk(OID["ipNetToMediaPhysAddress"])))
            data["fdb"] = await _fdb(walk, spec, names, data["vendor"])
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


async def _fdb(walk, spec, names, vendor):
    """Bảng MAC: Q-BRIDGE (đa số hãng) -> BRIDGE-MIB -> Cisco theo từng VLAN (community@vlan / context vlan-N)."""
    num = lambda d: {k: int(v) for k, v in d.items()}
    base_if = num(await walk(OID["dot1dBasePortIfIndex"]))
    fdb = fdb_entries(num(await walk(OID["dot1qTpFdbPort"])), num(await walk(OID["dot1qTpFdbStatus"])), base_if, names)
    if not fdb:
        fdb = fdb_entries(num(await walk(OID["dot1dTpFdbPort"])), num(await walk(OID["dot1dTpFdbStatus"])), base_if,
                          names)
    if fdb or vendor != "Cisco":
        return fdb
    vlans = sorted(int(k.split(".")[-1]) for k, v in (await walk(OID["vtpVlanState"])).items() if int(v) == 1)
    for vl in [v for v in vlans if not 1002 <= v <= 1005][:MAX_VLANS]:
        if str(spec.get("version")) == "3":
            a, ctx = None, ContextData(contextName=f"vlan-{vl}")
        else:
            a, ctx = snmp_auth(dict(spec, community=f"{spec.get('community') or 'public'}@{vl}")), None
        bif = num(await walk(OID["dot1dBasePortIfIndex"], a, ctx))
        fdb += fdb_entries(num(await walk(OID["dot1dTpFdbPort"], a, ctx)),
                           num(await walk(OID["dot1dTpFdbStatus"], a, ctx)), bif, names)
    return fdb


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
