"""Custom script: đồng bộ host NetBox -> Zabbix (chiều ngược lại là HealthCheck kéo problem từ Zabbix về).

NetBox là nguồn sự thật: Device / VM gắn tag "zabbix" được tạo / cập nhật thành host trên Zabbix (stack 07-zabbix).
  - Tên host = tên NetBox (ký tự lạ đổi thành "_"), tag netbox = "dcim.device:<id>" để 2 bên nhận ra nhau
  - Host group: "NetBox", "Site/<site>", "Role/<role>" (tự tạo nếu chưa có)
  - Interface theo mon_method: snmp / auto -> SNMPv2 (community lấy từ mon_snmp_community / MON_SNMP_COMMUNITY),
    tcp -> Zabbix agent. Địa chỉ = mon_address hoặc Primary IPv4. Host mon_method = docker bị bỏ qua.
  - Template: "ICMP Ping" + theo Platform: Windows -> "Windows by SNMP", còn lại -> "Linux by SNMP" (chỉ khi dùng SNMP).
    Chỉ THÊM template, không gỡ template bạn tự gắn trên Zabbix.
  - Tuỳ chọn: tắt (disable, không xoá) host Zabbix có tag netbox nhưng không còn gắn tag "zabbix" trong NetBox.
Cần ZABBIX_API_TOKEN trong .env (token của user có quyền ghi host). Bỏ "Commit" để xem trước, không gửi gì sang Zabbix.
"""
import os
import re

from extras.scripts import BooleanVar, Script
from dcim.models import Device
from virtualization.models import VirtualMachine

from netbox_monitor.mapping import Resolver
from netbox_monitor.probe import is_ip
from netbox_monitor.zabbix import NETBOX_TAG, ZabbixAPI, object_tag

TAG = "zabbix"
# mã số của Zabbix API cho SNMPv3 (hostinterface.details)
V3_LEVEL = {"noAuthNoPriv": 0, "authNoPriv": 1, "authPriv": 2}
V3_AUTH = {"MD5": 0, "SHA": 1, "SHA224": 2, "SHA256": 3, "SHA384": 4, "SHA512": 5}
V3_PRIV = {"DES": 0, "3DES": 0, "AES": 1, "AES192": 2, "AES256": 3}
COMMUNITY = os.environ.get("MON_SNMP_COMMUNITY", "lab-ro")
TPL_ICMP = os.environ.get("ZABBIX_TEMPLATE_ICMP", "ICMP Ping")
TPL_LINUX = os.environ.get("ZABBIX_TEMPLATE_LINUX", "Linux by SNMP")
TPL_WINDOWS = os.environ.get("ZABBIX_TEMPLATE_WINDOWS", "Windows by SNMP")
IF_AGENT, IF_SNMP = "1", "2"


def tech_name(name):
    return re.sub(r"[^0-9A-Za-z .\-_]", "_", name).strip()[:128] or "host"


class ZabbixSync(Script):
    class Meta:
        name = "Zabbix: đồng bộ host"
        description = "Tạo / cập nhật host trên Zabbix cho Device/VM gắn tag 'zabbix' (bỏ Commit để xem trước)"
        commit_default = False
        scheduling_enabled = True
        job_timeout = 300

    disable_stale = BooleanVar(default=False, label="Disable Zabbix hosts no longer tagged 'zabbix'")

    def run(self, data, commit):
        api = ZabbixAPI()
        if not api.configured:
            self.log_failure("Chưa đặt ZABBIX_API_TOKEN trong 06-netbox/.env (Zabbix: User settings -> API tokens), "
                             "rồi chạy: docker compose up -d netbox netbox-worker")
            return "Status: NOT CONFIGURED · ZABBIX_API_TOKEN chưa đặt · không đồng bộ host nào"
        try:
            self.log_info(f"Zabbix API {api.call('apiinfo.version')}")
            self.api, self.commit = api, commit
            self.groups = {g["name"]: g["groupid"] for g in api.call("hostgroup.get", {"output": ["groupid", "name"]})}
            self.templates = {t["host"]: t["templateid"] for t in api.call(
                "template.get", {"output": ["templateid", "host"],
                                 "filter": {"host": [TPL_ICMP, TPL_LINUX, TPL_WINDOWS]}})}
            for t in (TPL_ICMP, TPL_LINUX, TPL_WINDOWS):
                if t not in self.templates:
                    self.log_warning(f"Zabbix không có template '{t}' (bỏ qua khi gắn)")
            zhosts = api.call("host.get", {"output": ["hostid", "host", "name", "status"],
                                           "selectTags": "extend", "selectInterfaces": "extend",
                                           "selectParentTemplates": ["templateid"],
                                           "selectHostGroups": ["groupid"]})
        except Exception as exc:
            self.log_failure(f"Không gọi được Zabbix API: {exc}")
            return f"Status: FAILED · Zabbix API lỗi ({exc}) · không đồng bộ host nào"

        by_tag, by_name = {}, {}
        for h in zhosts:
            by_name[h["host"]] = h
            for t in h.get("tags") or []:
                if t["tag"] == NETBOX_TAG:
                    by_tag[t["value"]] = h

        resolver = Resolver()
        confs = [c for c in resolver.all_configs() if c.zabbix]
        if not confs:
            self.log_warning("Chưa có Device/VM nào gắn tag 'zabbix' hoặc khớp hồ sơ giám sát bật 'Đồng bộ sang Zabbix'")
        done = set()
        stats = {"created": 0, "updated": 0, "same": 0, "skipped": 0}
        for cfg in confs:
            obj = cfg.obj
            key = object_tag(obj)
            done.add(key)
            try:
                stats[self.sync_one(cfg, key, by_tag.get(key) or by_name.get(tech_name(obj.name)))] += 1
            except Exception as exc:
                stats["skipped"] += 1
                self.log_failure(f"Lỗi đồng bộ: {exc}", obj)

        disabled = 0
        if data.get("disable_stale"):
            for key, h in by_tag.items():
                if key not in done and h["status"] == "0":
                    disabled += 1
                    self.log_warning(f"Tắt host Zabbix '{h['host']}' (không còn tag 'zabbix' trong NetBox)")
                    if commit:
                        api.call("host.update", {"hostid": h["hostid"], "status": 1})
        return "\n".join([
            "Mode: " + ("COMMIT (đã gửi sang Zabbix)" if commit else "PREVIEW (chưa gửi sang Zabbix)"),
            f"Hosts in scope: {len(confs)} · Zabbix hosts: {len(zhosts)}",
            f"Created: {stats['created']} · Updated: {stats['updated']} · In sync (OK): {stats['same']} · "
            f"Skipped: {stats['skipped']} · Disabled: {disabled}",
        ])

    # -------------------------------------------------------------------
    def group_id(self, name):
        if name not in self.groups:
            self.log_info(f"Tạo host group '{name}'")
            self.groups[name] = self.api.call("hostgroup.create", {"name": name})["groupids"][0] \
                if self.commit else f"new:{name}"
        return self.groups[name]

    def sync_one(self, cfg, key, zh):
        obj = cfg.obj
        if cfg.method == "docker":
            self.log_info("Bỏ qua: container giám sát qua Docker API, không có địa chỉ riêng", obj)
            return "skipped"
        ip = cfg.address
        if not ip or not is_ip(ip):
            self.log_warning(f"Bỏ qua: cần địa chỉ IPv4 (đang có '{ip or '—'}')", obj)
            return "skipped"

        snmp = cfg.uses_snmp
        spec = cfg.snmp or {}
        v3 = snmp and str(spec.get("version")) == "3"
        community = spec.get("community") or COMMUNITY
        iface = {"type": IF_SNMP if snmp else IF_AGENT, "main": 1, "useip": 1, "ip": ip, "dns": "",
                 "port": str(spec.get("port") or 161) if snmp else "10050"}
        macros = []
        if v3:
            # mật khẩu đưa vào user macro dạng secret (type 1), không ghi thẳng vào interface
            iface["details"] = {"version": 3, "bulk": 1, "securityname": spec.get("user", ""), "contextname": "",
                                "securitylevel": V3_LEVEL.get(spec.get("level"), 2),
                                "authprotocol": V3_AUTH.get(spec.get("auth_proto"), 1),
                                "authpassphrase": "{$SNMPV3_AUTH}",
                                "privprotocol": V3_PRIV.get(spec.get("priv_proto"), 1),
                                "privpassphrase": "{$SNMPV3_PRIV}"}
            macros = [{"macro": "{$SNMPV3_AUTH}", "value": spec.get("auth_key") or "", "type": 1},
                      {"macro": "{$SNMPV3_PRIV}", "value": spec.get("priv_key") or "", "type": 1}]
        elif snmp:
            iface["details"] = {"version": 2, "bulk": 1, "community": "{$SNMP_COMMUNITY}"}
            macros = [{"macro": "{$SNMP_COMMUNITY}", "value": community, "type": 1}]

        group_names = ["NetBox"]
        if getattr(obj, "site", None):
            group_names.append(f"Site/{obj.site.name}")
        if getattr(obj, "role", None):
            group_names.append(f"Role/{obj.role.name}")
        tpl_names = [TPL_ICMP]
        if cfg.method == "icmp":
            pass
        elif snmp:
            plat = str(getattr(obj, "platform", "") or "").lower()
            tpl_names.append(TPL_WINDOWS if "windows" in plat else TPL_LINUX)
        tpl_ids = [self.templates[t] for t in tpl_names if t in self.templates]

        if zh is None:
            self.log_success(f"Tạo host Zabbix '{tech_name(obj.name)}' ({ip}, {'SNMP' if snmp else 'agent'}, "
                             f"template {', '.join(tpl_names)})", obj)
            if self.commit:
                self.api.call("host.create", {
                    "host": tech_name(obj.name), "name": str(obj)[:128],
                    "groups": [{"groupid": self.group_id(g)} for g in group_names],
                    "interfaces": [iface],
                    "templates": [{"templateid": t} for t in tpl_ids],
                    "tags": [{"tag": NETBOX_TAG, "value": key}],
                    "macros": macros,
                })
            else:
                for g in group_names:
                    self.group_id(g)
            return "created"

        # host đã có: bổ sung group / tag / template / interface còn thiếu, sửa IP nếu khác
        changes = []
        upd = {"hostid": zh["hostid"]}
        have_groups = {g["groupid"] for g in zh.get("hostgroups") or []}
        want_groups = {self.group_id(g) for g in group_names}
        if not want_groups <= have_groups:
            upd["groups"] = [{"groupid": g} for g in have_groups | want_groups]
            changes.append("host group")
        tags = zh.get("tags") or []
        if not any(t["tag"] == NETBOX_TAG and t["value"] == key for t in tags):
            upd["tags"] = [{"tag": t["tag"], "value": t["value"]} for t in tags if t["tag"] != NETBOX_TAG] + \
                [{"tag": NETBOX_TAG, "value": key}]
            changes.append("tag netbox")
        if zh.get("name") != str(obj)[:128]:
            upd["name"] = str(obj)[:128]
            changes.append("tên hiển thị")
        if len(upd) > 1 and self.commit:
            self.api.call("host.update", upd)

        have_tpl = {t["templateid"] for t in zh.get("parentTemplates") or []}
        add_tpl = [t for t in tpl_ids if t not in have_tpl]
        if add_tpl:
            changes.append("template")
            if self.commit:
                self.api.call("host.massadd", {"hosts": [{"hostid": zh["hostid"]}],
                                               "templates": [{"templateid": t} for t in add_tpl]})

        cur = next((i for i in zh.get("interfaces") or [] if i["type"] == iface["type"] and i["main"] == "1"), None)
        if cur is None:
            changes.append(f"interface {'SNMP' if snmp else 'agent'}")
            if self.commit:
                self.api.call("hostinterface.create", {"hostid": zh["hostid"], **iface})
        elif cur["ip"] != ip:
            changes.append(f"IP {cur['ip']} -> {ip}")
            if self.commit:
                self.api.call("hostinterface.update", {"interfaceid": cur["interfaceid"], "ip": ip, "useip": 1})

        if not changes:
            self.log_success(f"[OK] Host Zabbix '{zh['host']}' khớp NetBox · {ip} · {'SNMP' if snmp else 'agent'} · "
                             f"{'enabled' if zh.get('status') == '0' else 'disabled'} · template {', '.join(tpl_names)}",
                             obj)
            return "same"
        self.log_success(f"Cập nhật host Zabbix '{zh['host']}': {', '.join(changes)}", obj)
        return "updated"
