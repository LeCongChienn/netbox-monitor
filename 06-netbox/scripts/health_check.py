"""Custom script NetBox: giám sát toàn hệ thống ngay trong NetBox (không cần Zabbix).

Đối tượng nào được giám sát và giám sát thế nào do netbox_monitor/mapping.py quyết định:
  tag "monitor" hoặc Hồ sơ giám sát "tự đưa vào" (Monitor -> Hồ sơ giám sát), tag "no-monitor" để loại trừ;
  custom field mon_* trên từng máy ghi đè hồ sơ. Phương thức:
  - tcp    : mở thử các cổng (mặc định 22) -> chỉ biết sống / chết
  - icmp   : chỉ ping (thiết bị mạng chưa bật SNMP)
  - snmp   : SNMP v2c / v3 theo SNMP credential của hồ sơ
             -> uptime, CPU, RAM, disk, interface, cảm biến (IF-MIB, HOST-RESOURCES-MIB, UCD-SNMP-MIB...)
  - auto   : thử SNMP, không trả lời thì lùi về TCP
  - ssh    : agentless qua cổng SSH (SSH credential): uptime, CPU, RAM, disk, interface, nhiệt độ - như SNMP
  - docker : trạng thái container qua docker-proxy

Tag job (Monitor -> Tag jobs) cũng chạy ở đây: Monitor (đưa lên bảng), Inventory (SSH vào cập nhật OS / vCPU / RAM /
disk / interface / MAC / IP / serial theo chu kỳ của job), Maintenance (gắn tag = im cảnh báo).

Kết quả ghi vào custom field (nhóm "Monitoring"):
  Device / VM        : mon_status (ok/warning/down), mon_message, mon_uptime, mon_cpu, mon_mem, mon_disk,
                       mon_ifaces, mon_checked
  Interface / VM if  : mon_link (up/down/unknown), mon_speed (Mbps)
  Cable              : mon_link (suy từ 2 đầu interface), mon_message
  Virtual chassis, Cluster : mon_status + mon_message = trạng thái xấu nhất của Device/VM thành viên

Mỗi lần chạy (mỗi phút) ghi BÁO CÁO ĐẦY ĐỦ, kể cả khi mọi thứ OK: một dòng cho từng host (trạng thái, phương thức,
địa chỉ, chỉ số chính), cable, nhóm (site / rack / cluster...), web check, Zabbix, máy chưa giám sát (gom theo lý do),
problem đang mở và bảng tổng kết. Job cũ tự xoá theo JOB_RETENTION (Config revision).
Chỉ số thay đổi liên tục (CPU, RAM...) được cập nhật không qua changelog để lịch sử không bị rác.

Từ plugin netbox_monitor v2 (giống Zabbix): mỗi số liệu là một Item (lưu History / Trend), Trigger cấu hình trên giao
diện (Monitor -> Triggers / Templates) sinh Problem có mức độ, Action gửi email (phát sinh / hồi phục / nhắc lại),
Maintenance tạm ngưng cảnh báo. Script này chỉ THU THẬP rồi giao cho netbox_monitor.engine.
mon_status của Device/VM = down nếu mất kết nối, warning nếu còn problem đang mở, ok nếu không.
"""
import asyncio
import json
import os
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
import socket
import uuid
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.core.cache import cache
from django.utils import timezone

from dcim.models import Cable, CableTermination, Device, Interface, VirtualChassis
from extras.scripts import Script
from netbox.context_managers import event_tracking
from utilities.request import NetBoxFakeRequest
from virtualization.models import Cluster, VirtualMachine, VMInterface

from netbox_monitor.choices import SEVERITY_LEVEL
from netbox_monitor import checks as web_checks, inventory, sshprobe, zabbix
from netbox_monitor.engine import Engine
from netbox_monitor.mapping import TAG_MONITOR, Resolver
from netbox_monitor.models import Problem, WebCheck
from netbox_monitor.probe import HAS_SNMP, icmp_ping, is_ip, snmp_auth, snmp_target, tcp_rtt
from netbox_monitor.utils import fmt_value

if HAS_SNMP:
    from pysnmp.hlapi.v3arch.asyncio import ContextData, ObjectIdentity, ObjectType, SnmpEngine, get_cmd, walk_cmd

# ---------------------------------------------------------------------------
# Cấu hình (đổi bằng biến môi trường trong .env của NetBox)
# ---------------------------------------------------------------------------
TAG = TAG_MONITOR
# Đối tượng nào được giám sát, bằng phương thức / địa chỉ / credential nào: xem netbox_monitor/mapping.py
# (tag monitor + custom field mon_* + Hồ sơ giám sát + SNMP credential trong menu Monitor)
# Phân vùng không giám sát (squashfs của snap, mount nội bộ WSL, pseudo-fs...) - đổi bằng MON_DISK_EXCLUDE (regex)
DISK_EXCLUDE = re.compile(os.environ.get(
    "MON_DISK_EXCLUDE", r"^/(snap|usr/src|usr/lib/wsl|usr/lib/modules|mnt/wsl|mnt/wslg|tmp/\.X11-unix|run|dev|sys|proc|boot/efi|init)(/|$)"))
DOCKER_URL = os.environ.get("MON_DOCKER_URL", "http://docker-proxy:2375")   # docker-socket-proxy chỉ đọc

LABEL = {"ok": "OK", "warning": "WARNING", "down": "DOWN", "unknown": "UNKNOWN", "up": "UP"}
SEVERITY = {"down": 3, "warning": 2, "ok": 1}

OID = {
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "hrSystemUptime": "1.3.6.1.2.1.25.1.1.0",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifOper": "1.3.6.1.2.1.2.2.1.8",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",     # Windows: tên kết nối ("Wi-Fi", "VMnet8"...)
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "ifHCIn": "1.3.6.1.2.1.31.1.1.1.6",       # bộ đếm byte 64-bit -> traffic
    "ifHCOut": "1.3.6.1.2.1.31.1.1.1.10",
    "ifInErr": "1.3.6.1.2.1.2.2.1.14",
    "ifOutErr": "1.3.6.1.2.1.2.2.1.20",
    "lmTempName": "1.3.6.1.4.1.2021.13.16.2.1.2",   # LM-SENSORS-MIB (net-snmp + lm-sensors), milli °C
    "lmTempValue": "1.3.6.1.4.1.2021.13.16.2.1.3",
    "lmFanName": "1.3.6.1.4.1.2021.13.16.3.1.2",
    "lmFanValue": "1.3.6.1.4.1.2021.13.16.3.1.3",
    "entSensType": "1.3.6.1.2.1.99.1.1.1.1",        # ENTITY-SENSOR-MIB (switch / router): 8 = celsius, 10 = rpm
    "entSensPrec": "1.3.6.1.2.1.99.1.1.1.3",
    "entSensValue": "1.3.6.1.2.1.99.1.1.1.4",
    "entPhysName": "1.3.6.1.2.1.47.1.1.1.1.7",
    "hrCpu": "1.3.6.1.2.1.25.3.3.1.2",
    "hrStType": "1.3.6.1.2.1.25.2.3.1.2",
    "hrStDescr": "1.3.6.1.2.1.25.2.3.1.3",
    "hrStSize": "1.3.6.1.2.1.25.2.3.1.5",
    "hrStUsed": "1.3.6.1.2.1.25.2.3.1.6",
    "hrStUnit": "1.3.6.1.2.1.25.2.3.1.4",
    "memTotal": "1.3.6.1.4.1.2021.4.5.0",
    "memAvail": "1.3.6.1.4.1.2021.4.6.0",
    "memBuffer": "1.3.6.1.4.1.2021.4.14.0",
    "memCached": "1.3.6.1.4.1.2021.4.15.0",
    "ssCpuIdle": "1.3.6.1.4.1.2021.11.11.0",
}
HR_RAM, HR_DISK = "1.3.6.1.2.1.25.2.1.2", "1.3.6.1.2.1.25.2.1.4"


# ---------------------------------------------------------------------------
# Thu thập dữ liệu
# ---------------------------------------------------------------------------
# Số luồng thu thập: chủ yếu là chờ mạng (ping / TCP / Docker API) nên để cao; SSH tốn CPU khi bắt tay -> ít hơn
IO_WORKERS = int(os.environ.get("MON_IO_WORKERS", "64"))
SSH_WORKERS = int(os.environ.get("MON_SSH_WORKERS", "16"))


def fmt_uptime(seconds):
    d, rem = divmod(int(seconds), 86400)
    h, rem = divmod(rem, 3600)
    return f"{d}d {h}h {rem // 60}m" if d else f"{h}h {rem // 60}m"


def _missing(val):
    return val.__class__.__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView")


async def _get(engine, auth, target, oids):
    err, status, _, binds = await get_cmd(engine, auth, target, ContextData(),
                                          *[ObjectType(ObjectIdentity(o)) for o in oids], lookupMib=False)
    if err or status:
        return None
    return {str(n): v for n, v in binds if not _missing(v)}


async def _walk(engine, auth, target, base):
    out = {}
    async for err, status, _, binds in walk_cmd(engine, auth, target, ContextData(), ObjectType(ObjectIdentity(base)),
                                                lexicographicMode=False, lookupMib=False):
        if err or status:
            break
        for n, v in binds:
            out[str(n)[len(base) + 1:]] = v
    return out


async def snmp_poll(ip, spec):
    """spec = SNMP credential (v2c / v3) đã phân giải. Trả về dict chỉ số, hoặc None nếu không trả lời SNMP."""
    engine = SnmpEngine()
    try:
        auth = snmp_auth(spec)
        target = await snmp_target(ip, spec)
        base = await _get(engine, auth, target, [OID["sysUpTime"]])
        if base:                                # hrSystemUptime = uptime của OS; sysUpTime chỉ là uptime của snmpd
            hr = await _get(engine, auth, target, [OID["hrSystemUptime"]])
            if hr and OID["hrSystemUptime"] in hr:
                base[OID["sysUpTime"]] = hr[OID["hrSystemUptime"]]
        if not base:
            return None
        res = {"uptime": int(base[OID["sysUpTime"]]) / 100}

        names = await _walk(engine, auth, target, OID["ifName"])
        descr = await _walk(engine, auth, target, OID["ifDescr"])
        alias = await _walk(engine, auth, target, OID["ifAlias"])
        oper = await _walk(engine, auth, target, OID["ifOper"])
        speed = await _walk(engine, auth, target, OID["ifHighSpeed"])
        c_in = await _walk(engine, auth, target, OID["ifHCIn"])
        c_out = await _walk(engine, auth, target, OID["ifHCOut"])
        e_in = await _walk(engine, auth, target, OID["ifInErr"])
        e_out = await _walk(engine, auth, target, OID["ifOutErr"])
        ifaces = {}
        for idx, st in oper.items():
            info = {
                "status": "up" if int(st) == 1 else "down",
                "speed": int(speed[idx]) if idx in speed else None,                  # Mbps
                "in": int(c_in[idx]) if idx in c_in else None,                      # byte (counter)
                "out": int(c_out[idx]) if idx in c_out else None,
                "err": (int(e_in[idx]) + int(e_out.get(idx, 0))) if idx in e_in else None,
            }
            for key in (names.get(idx), alias.get(idx) or None, descr.get(idx)):
                if key is not None:
                    ifaces.setdefault(str(key).lower(), info)
        res["ifaces"] = ifaces

        cpu = await _walk(engine, auth, target, OID["hrCpu"])
        res["cpu"] = round(sum(int(v) for v in cpu.values()) / len(cpu)) if cpu else None
        res["ncpu"] = len(cpu) or None          # số CPU logic -> đồng bộ vCPU
        if res["cpu"] is None:                  # dự phòng: UCD ssCpuIdle (container, một số bản Linux/VyOS)
            idle = await _get(engine, auth, target, [OID["ssCpuIdle"]])
            if idle and OID["ssCpuIdle"] in idle:
                res["cpu"] = max(0, 100 - int(idle[OID["ssCpuIdle"]]))

        mem = await _get(engine, auth, target, [OID["memTotal"], OID["memAvail"], OID["memBuffer"], OID["memCached"]])
        res["mem"] = None
        if mem and OID["memTotal"] in mem and OID["memAvail"] in mem and int(mem[OID["memTotal"]]):
            total = int(mem[OID["memTotal"]])
            res["mem_mb"] = round(total / 1024)          # memTotalReal (KB) -> đồng bộ Memory
            used = total - int(mem[OID["memAvail"]]) - int(mem.get(OID["memBuffer"], 0)) - int(mem.get(OID["memCached"], 0))
            res["mem"] = max(0, round(used * 100 / total))

        st_type = await _walk(engine, auth, target, OID["hrStType"])
        if st_type:
            st_descr = await _walk(engine, auth, target, OID["hrStDescr"])
            st_size = await _walk(engine, auth, target, OID["hrStSize"])
            st_used = await _walk(engine, auth, target, OID["hrStUsed"])
            st_unit = await _walk(engine, auth, target, OID["hrStUnit"])
            disks, sizes = {}, {}
            for idx, t in st_type.items():
                size = int(st_size.get(idx, 0))
                if not size:
                    continue
                pct = round(int(st_used.get(idx, 0)) * 100 / size)
                mb = round(size * int(st_unit.get(idx, 0)) / 1048576)
                if str(t) == HR_DISK or t.prettyPrint() == HR_DISK:
                    disks[str(st_descr.get(idx, idx))] = pct
                    sizes[str(st_descr.get(idx, idx))] = mb
                elif str(t) == HR_RAM or t.prettyPrint() == HR_RAM:
                    if res["mem"] is None:
                        res["mem"] = pct
                    res.setdefault("mem_mb", mb)
            # Windows: "C:\ Label:xxx  Serial Number yyy" -> "C:\"; bỏ mount chỉ-đọc / hệ thống (luôn 100%)
            res["disks"] = {re.split(r"\s+Label:", k)[0].strip(): v for k, v in disks.items()
                            if not DISK_EXCLUDE.search(k)}
            res["disk"] = disks.get("/", max(disks.values()) if disks else None)
            # dung lượng ổ hệ thống: "/" (Linux) hoặc "C:\..." (Windows), không có thì ổ lớn nhất
            root = next((k for k in sizes if k == "/" or k.upper().startswith("C:")), None)
            res["disk_mb"] = sizes[root] if root else (max(sizes.values()) if sizes else None)
        else:
            res["disk"] = None
            res["disks"] = {}

        # cảm biến phần cứng: LM-SENSORS (Linux) và ENTITY-SENSOR (thiết bị mạng)
        temps, fans = {}, {}
        t_name = await _walk(engine, auth, target, OID["lmTempName"])
        if t_name:
            t_val = await _walk(engine, auth, target, OID["lmTempValue"])
            for idx, n in t_name.items():
                if idx in t_val and int(t_val[idx]) > 0:
                    temps[str(n)] = int(t_val[idx]) / 1000
            f_name = await _walk(engine, auth, target, OID["lmFanName"])
            f_val = await _walk(engine, auth, target, OID["lmFanValue"]) if f_name else {}
            for idx, n in f_name.items():
                if idx in f_val:
                    fans[str(n)] = int(f_val[idx])
        s_type = await _walk(engine, auth, target, OID["entSensType"])
        if s_type:
            s_val = await _walk(engine, auth, target, OID["entSensValue"])
            s_prec = await _walk(engine, auth, target, OID["entSensPrec"])
            p_name = await _walk(engine, auth, target, OID["entPhysName"])
            for idx, t in s_type.items():
                if idx not in s_val:
                    continue
                val = int(s_val[idx]) / (10 ** int(s_prec.get(idx, 0)))
                name = str(p_name.get(idx) or f"sensor{idx}")
                if int(t) == 8:
                    temps[name] = val
                elif int(t) == 10:
                    fans[name] = val
        res["temps"], res["fans"] = temps, fans
        return res
    except Exception:
        return None
    finally:
        engine.close_dispatcher()


def _docker_get(path, timeout=8):
    with urllib.request.urlopen(f"{DOCKER_URL}{path}", timeout=timeout) as r:
        return json.load(r)


def docker_poll(name):
    """Trạng thái + CPU/RAM container qua docker-proxy (chỉ đọc). None = không gọi được Docker API."""
    try:
        try:
            j = _docker_get(f"/containers/{urllib.parse.quote(name)}/json")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {"exists": False}
            raise
        st = j["State"]
        res = {"exists": True, "running": st.get("Running", False), "state": st.get("Status"),
               "exit_code": st.get("ExitCode"), "health": (st.get("Health") or {}).get("Status"),
               "cpu": None, "mem": None, "uptime": 0, "restarts": j.get("RestartCount")}
        hc = j.get("HostConfig") or {}
        res["ncpu"] = round(hc["NanoCpus"] / 1e9, 2) if hc.get("NanoCpus") else None
        res["mem_limit_mb"] = round(hc["Memory"] / 1048576) if hc.get("Memory") else None
        if not res["running"]:
            return res
        started = re.sub(r"(\.\d{6})\d*", r"\1", st["StartedAt"]).replace("Z", "+00:00")
        res["uptime"] = (timezone.now() - datetime.fromisoformat(started)).total_seconds()
        s = _docker_get(f"/containers/{urllib.parse.quote(name)}/stats?stream=false")
        cpu, pre = s.get("cpu_stats", {}), s.get("precpu_stats", {})
        d_cpu = cpu.get("cpu_usage", {}).get("total_usage", 0) - pre.get("cpu_usage", {}).get("total_usage", 0)
        d_sys = cpu.get("system_cpu_usage", 0) - pre.get("system_cpu_usage", 0)
        if d_sys > 0:
            res["cpu"] = round(d_cpu / d_sys * 100)              # % tổng CPU của host Docker
        m = s.get("memory_stats", {})
        if m.get("limit"):
            used = m.get("usage", 0) - (m.get("stats", {}).get("inactive_file") or m.get("stats", {}).get("cache", 0))
            res["mem"] = max(0, round(used * 100 / m["limit"]))
        return res
    except Exception:
        return None


async def snmp_poll_all(jobs):
    return await asyncio.gather(*(snmp_poll(ip, spec) for ip, spec in jobs))


# ---------------------------------------------------------------------------
# Ghi dữ liệu + changelog
# ---------------------------------------------------------------------------
def change_context(request):
    """Chạy theo lịch thì không có request -> tạo request giả (user 'healthcheck') để có changelog + event rule."""
    if request is not None:
        return nullcontext()
    user, _ = get_user_model().objects.get_or_create(username="healthcheck", defaults={"is_active": False})
    return event_tracking(NetBoxFakeRequest({
        "META": {}, "COOKIES": {}, "POST": {}, "GET": {}, "FILES": {},
        "user": user, "path": "", "method": "POST", "id": uuid.uuid4(),
    }))


def apply(obj, tracked, metrics=None):
    """tracked: field quan trọng (đổi -> save + changelog). metrics: field đổi liên tục (update thẳng, không changelog).
    Trả về giá trị cũ của field trạng thái đầu tiên trong tracked."""
    cf = obj.custom_field_data
    first = next(iter(tracked))
    old = cf.get(first)
    if any(cf.get(k) != v for k, v in tracked.items()):
        obj.snapshot()
        cf.update(tracked)
        cf.update(metrics or {})
        obj.save()
    elif metrics and any(cf.get(k) != v for k, v in metrics.items()):
        cf.update(metrics)
        type(obj).objects.filter(pk=obj.pk).update(custom_field_data=cf)
    return old


def worst(statuses):
    vals = [s for s in statuses if s in SEVERITY]
    return max(vals, key=SEVERITY.get) if vals else None


class HealthCheck(Script):
    class Meta:
        name = "Health check (ICMP + TCP + SNMP + SSH + Docker)"
        description = ("Thu thập số liệu Device/VM theo tag job / hồ sơ giám sát (ping, cổng, uptime, CPU, RAM, ổ đĩa, "
                       "traffic, cảm biến), đánh giá trigger -> problem, gửi email theo Action, chạy tag job Inventory "
                       "(SSH) / Maintenance, tổng hợp trạng thái lên cable / VC / rack / location / site / cluster")
        commit_default = True
        scheduling_enabled = True
        job_timeout = 300

    # -------------------------------------------------------------------
    def run(self, data, commit):
        self.events = []                        # thay đổi trạng thái cable / VC / rack... (chỉ ghi log)
        self.problem_events = []                # sự kiện problem từ engine (phát sinh / hồi phục)
        self.rows = []                          # (obj, status) của mọi host -> bảng tổng kết
        t_start = time.monotonic()
        self.resolver = Resolver()
        self.known_keys = sshprobe.known_keys()     # host key SSH đã tin cậy (nạp trước khi chạy song song)
        self.ssh_seen = []
        configs = self.resolver.all_configs(only_candidates=False)
        self.cfg = {(type(c.obj), c.obj.pk): c for c in configs if c.monitored}
        targets = [c.obj for c in configs if c.monitored]
        self.mark_unmonitored([c for c in configs if not c.monitored])

        # Web check chạy song song với thu thập host (I/O mạng)
        with ThreadPoolExecutor(max_workers=1) as ex:
            web_future = ex.submit(web_checks.run_all)
            results = self.collect(targets) if targets else []
            web_results = web_future.result()
        now_dt = timezone.now().replace(microsecond=0)
        now = now_dt.isoformat(timespec="seconds")
        self.engine = Engine(resolver=self.resolver)
        cables = groups = 0
        with change_context(getattr(self, "request", None)):
            self.remember_host_keys(now_dt)
            self.log_info(f"━━ Hosts ({len(targets)}) ━━")
            for obj, res in zip(targets, results):
                self.update_target(obj, res, now, now_dt)
            if targets:
                self.log_info("━━ Cables ━━")
                cables = self.update_cables(targets)
                if not cables:
                    self.log_info("No cables between monitored devices")
                self.log_info("━━ Groups (site / location / rack / cluster / virtual chassis) ━━")
                groups = self.rollup(targets)
            self.log_info(f"━━ Web checks ({len(web_results)}) ━━")
            for check, values, opdata, res in web_results:
                self.update_web_check(check, values, opdata, res, now_dt)
            self.log_info("━━ Zabbix ━━")
            self.pull_zabbix(now_dt)
            self.engine.notify(self.problem_events + self.engine.repeats(now_dt), now_dt)
            self.inventoried = self.run_inventory(commit)
        for level, msg, obj in self.engine.log:
            getattr(self, f"log_{level}")(msg, obj)
        if now_dt.minute % 10 == 0:
            self.engine.housekeeping(now_dt)
        # số liệu của chính bộ giám sát -> trang "Trạng thái hệ thống" (job yên ổn bị xoá nên lưu vào cache)
        cache.set("netbox_monitor:last_run", {
            "time": now_dt.isoformat(), "duration": round(time.monotonic() - t_start, 2),
            "hosts": len(targets), "web_checks": len(web_results),
            "by_method": dict(Counter(self.cfg[(type(o), o.pk)].method for o in targets)),
            "snmp_fail": sum(1 for r in results if (r.get("method") == "snmp" and not r.get("data")) or r.get("auto")),
            "unmonitored": len(configs) - len(targets),
            "events": len(self.problem_events),
        }, 86400)
        unmonitored = [c for c in configs if not c.monitored]
        self.report_unmonitored(unmonitored)
        active = self.report_problems()
        return self.summary(targets, unmonitored, web_results, cables, groups, active, time.monotonic() - t_start)

    # ------------------------------------------------------------------- báo cáo
    def report_host(self, obj, status, msg, values, problems=(), maint=None):
        """Một dòng cho MỌI host ở mỗi lần chạy (kể cả OK): trạng thái, phương thức, địa chỉ, chỉ số chính."""
        c = self.conf(obj)
        v = {k: s for k, s in values.items() if s.get("value") is not None}

        def f(key):
            s = v.get(key)
            return fmt_value(s["value"], s.get("units", "")) if s else None

        def comp(key):                          # 'disk[/]' -> '/'
            return key[key.index("[") + 1:-1]

        parts = [f"{c.method_label} · {c.address or '—'}"]
        for key, label in (("uptime", "Uptime"), ("cpu", "CPU"), ("mem", "Memory")):
            if f(key):
                parts.append(f"{label} {f(key)}")
        disks = [f"{comp(k)} {fmt_value(s['value'], '%')}" for k, s in v.items() if k.startswith("disk[")]
        if disks:
            parts.append("Disk " + ", ".join(disks))
        ifs = [s["value"] for k, s in v.items() if k.startswith("if.status[")]
        if ifs:
            parts.append(f"Interfaces {int(sum(ifs))}/{len(ifs)} up")
        if "icmp.ping" in v:
            parts.append(f"Ping {f('icmp.rtt') or ''}, loss {f('icmp.loss')}".replace(" ,", "")
                         if v["icmp.ping"]["value"] else "Ping no reply")
        ports = [f"{comp(k)} {'open' if s['value'] else 'closed'}" for k, s in v.items() if k.startswith("tcp.port[")]
        if ports:
            parts.append("TCP " + ", ".join(ports) + (f" ({f('tcp.rtt')})" if f("tcp.rtt") else ""))
        if "docker.health" in v:
            parts.append("Health " + ("healthy" if v["docker.health"]["value"] else "unhealthy"))
        if f("docker.restarts") is not None:
            parts.append(f"Restarts {f('docker.restarts')}")
        sensors = [f"{comp(k)} {fmt_value(s['value'], s.get('units', ''))}" for k, s in v.items()
                   if k.startswith(("temp[", "fan["))]
        if sensors:
            parts.append("Sensors " + ", ".join(sensors))
        if problems:
            parts.append(f"Active problems {len(problems)}")
        if maint:
            parts.append(f"Maintenance: {maint}")
        parts.append(f"Details: {msg or '—'}")
        log = {"ok": self.log_success, "warning": self.log_warning, "down": self.log_failure}.get(status, self.log_info)
        log(f"[{LABEL.get(status, status)}] " + " · ".join(parts), obj)
        self.rows.append((obj, status))

    def report_unmonitored(self, configs):
        """Máy chưa giám sát: gom theo lý do (một dòng / lý do) để log không phình to khi có hàng trăm máy."""
        self.log_info(f"━━ Not monitored ({len(configs)}) ━━")
        if not configs:
            self.log_info("Every Device/VM in scope is monitored")
            return
        by_reason = defaultdict(list)
        for c in configs:
            by_reason[c.reason].append(c.obj)
        for reason, objs in sorted(by_reason.items(), key=lambda x: -len(x[1])):
            names = ", ".join(str(o) for o in objs[:25]) + (f" (+{len(objs) - 25})" if len(objs) > 25 else "")
            self.log_info(f"[NOT MONITORED] {len(objs)} · {reason} · {names}", objs[0] if len(objs) == 1 else None)
        self.log_info("Xem / bật giám sát hàng loạt: Monitor → Monitoring coverage (/plugins/monitor/coverage/)")

    def report_problems(self):
        active = list(Problem.objects.filter(resolved__isnull=True).order_by("-started"))
        self.log_info(f"━━ Active problems ({len(active)}) ━━")
        if not active:
            self.log_success("No active problems")
        for p in active:
            log = self.log_failure if SEVERITY_LEVEL.get(p.severity, 0) >= 4 else self.log_warning
            flags = (" · ACK" if p.acknowledged else "") + (" · in maintenance" if p.in_maintenance else "")
            log(f"[{p.get_severity_display()}] {p.object_repr}: {p.name} · {p.duration_display}{flags}"
                f"{' · ' + p.opdata if p.opdata else ''}", p)
        return active

    def summary(self, targets, unmonitored, web_results, cables, groups, active, duration):
        st = Counter(s for _, s in self.rows)
        by_method = Counter(self.conf(o).method for o in targets)
        web_down = sum(1 for _, v, _, _ in web_results if not v["web.up"]["value"])
        opened = sum(1 for k, _ in self.problem_events if k == "problem")
        sev = Counter(p.get_severity_display() for p in active)
        overall = "DOWN" if st.get("down") else "WARNING" if (st.get("warning") or active) else "OK"
        lines = [
            f"Overall: {overall}",
            f"Hosts: {len(targets)} monitored · {st.get('ok', 0)} OK · {st.get('warning', 0)} warning · "
            f"{st.get('down', 0)} down · {st.get('unknown', 0)} unknown · {len(unmonitored)} not monitored",
            "Methods: " + (", ".join(f"{m} {n}" for m, n in by_method.most_common()) or "—"),
            f"Web checks: {len(web_results)} · {len(web_results) - web_down} up · {web_down} down",
            f"Cables: {cables} · Groups: {groups}",
            f"Inventory (SSH): {getattr(self, 'inventoried', 0)} hosts collected this run",
            f"Active problems: {len(active)}" + (" (" + ", ".join(f"{k} {n}" for k, n in sev.most_common()) + ")"
                                                 if active else ""),
            f"This run: {opened} new problems, {len(self.problem_events) - opened} resolved, "
            f"{len(self.events)} status changes",
            f"Duration: {duration:.1f}s",
        ]
        return "\n".join(lines)

    # -------------------------------------------------------------------
    def update_web_check(self, check, values, opdata, res, now_dt):
        """Kết quả web check -> engine (item/trigger/problem) + cột trạng thái của WebCheck (QuerySet.update)."""
        events, open_problems = self.engine.process(check, values, True, opdata, now_dt)
        self.problem_events += events
        status = "down" if not res["up"] else ("warning" if open_problems else "ok")
        WebCheck.objects.filter(pk=check.pk).update(
            status=status, last_code=res["code"], last_time=res["time"] if res["code"] is not None else None,
            cert_expiry=res["cert"], last_checked=now_dt, last_error=(res["error"] or "")[:300])
        parts = [f"{check.method} {check.url}", f"HTTP {res['code'] if res['code'] is not None else '—'}"]
        if res["code"] is not None and res["time"] is not None:
            parts.append(f"Response time {res['time']:.0f} ms")
        if check.match_text:
            parts.append(f"Content match {'yes' if res.get('match') else 'no'}")
        if res["cert"]:
            parts.append(f"SSL expires in {(res['cert'] - now_dt).days} days")
        if open_problems:
            parts.append(f"Active problems {len(open_problems)}")
        if res["error"]:
            parts.append(f"Error: {res['error']}")
        log = {"ok": self.log_success, "warning": self.log_warning}.get(status, self.log_failure)
        log(f"[{LABEL[status]}] " + " · ".join(parts), check)
        for kind, p in events:
            if kind == "problem":
                log = self.log_failure if SEVERITY_LEVEL.get(p.severity, 0) >= 4 else self.log_warning
                log(f"PROBLEM [{p.get_severity_display()}] {p.name} · {p.opdata}", check)
            else:
                self.log_success(f"RESOLVED [{p.get_severity_display()}] {p.name} · duration {p.duration_display}", check)

    def pull_zabbix(self, now_dt):
        """Problem từ Zabbix (nếu đã cấu hình ở Monitor → Settings → Zabbix) -> Problem của NetBox, theo bảo trì."""
        cfg = zabbix.config()
        if not cfg["enabled"]:
            self.log_info("Zabbix integration not configured (Monitor → Settings → Zabbix) · skipped")
            return
        if not cfg["pull_problems"]:
            self.log_info("Zabbix: pulling problems is turned off · skipped")
            return
        events = zabbix.pull_problems(now_dt, self.engine.log)
        n_open = Problem.objects.filter(item_key__startswith="zabbix:", resolved__isnull=True).count()
        self.log_info(f"Zabbix problems pulled · {n_open} active from Zabbix · {len(events)} events this run")
        for kind, p in events:
            host = p.object
            if kind == "problem":
                maint = self.engine.maintenance_for(host) if host is not None else None
                if maint:
                    Problem.objects.filter(pk=p.pk).update(in_maintenance=True)
                    p.in_maintenance = True
                    if maint.mode == "silent":
                        continue
                self.log_warning(f"ZABBIX PROBLEM [{p.get_severity_display()}] {p.name}", host)
            else:
                self.log_success(f"ZABBIX RESOLVED {p.name} · duration {p.duration_display}", host)
            self.problem_events.append((kind, p))

    @staticmethod
    def mark_unmonitored(configs):
        """Device/VM chưa giám sát vẫn hiện trên bảng Monitor với trạng thái 'Chưa giám sát' + lý do (không changelog)."""
        for c in configs:
            obj, msg = c.obj, c.reason[:500]
            cf = obj.custom_field_data
            if cf.get("mon_status") != "unknown" or cf.get("mon_message") != msg:
                cf.update(mon_status="unknown", mon_message=msg)
                type(obj).objects.filter(pk=obj.pk).update(custom_field_data=cf)

    def conf(self, obj):
        return self.cfg[(type(obj), obj.pk)]

    # ------------------------------------------------------------------- SSH
    def ssh_poll(self, address, spec):
        """Gọi trong thread: chỉ đọc self.known_keys (nạp sẵn ở luồng chính), ghi kết quả host key vào hàng đợi."""
        port = int(spec.get("port") or 22)
        r = sshprobe.poll(address, spec, self.known_keys.get((address, port)), DISK_EXCLUDE)
        self.ssh_seen.append((address, port, r))
        return r

    def remember_host_keys(self, now_dt):
        """Luồng chính: lưu host key mới (TOFU, có changelog), đánh dấu khoá bị từ chối."""
        done = set()
        for address, port, r in self.ssh_seen:
            if (address, port) in done or not r.get("hostkey"):
                continue
            done.add((address, port))
            state = sshprobe.remember(address, port, r, now_dt)
            if state == "new":
                self.log_info(f"SSH host key mới của {address}:{port} đã được ghi nhớ (trust on first use): "
                              f"{r['hostkey']['key_type']} {r['hostkey']['fingerprint']}")
                self.known_keys[(address, port)] = r["hostkey"]

    def run_inventory(self, commit):
        """Tag job Inventory: SSH vào máy gắn tag, cập nhật NetBox theo chu kỳ (interval) của job."""
        jobs = self.resolver.other_jobs.get("inventory", {})
        if not jobs:
            return 0
        self.log_info(f"━━ Inventory via SSH (tag jobs: {', '.join(sorted(jobs))}) ━━")
        due = []
        for model in (Device, VirtualMachine):
            for obj in (model.objects.filter(tags__slug__in=list(jobs)).distinct()
                        .select_related("primary_ip4").prefetch_related("tags")):
                for job in self.resolver.jobs_of_type(obj, "inventory"):
                    key = f"netbox_monitor:inventory:{model._meta.model_name}:{obj.pk}:{job.pk}"
                    if cache.get(key):
                        continue
                    c = self.resolver.resolve(obj)
                    if not c.address:
                        self.log_warning(f"[INVENTORY] {obj}: không có địa chỉ (Primary IPv4 / Monitor address)", obj)
                        continue
                    if job.ssh_credential is None:
                        continue
                    try:
                        spec = job.ssh_credential.as_spec()
                    except ValueError as exc:
                        self.log_failure(f"[INVENTORY] {obj}: {exc}", obj)
                        continue
                    due.append((obj, job, key, c.address, spec))
        if not due:
            self.log_info("Không có máy nào tới lượt thu thập (theo chu kỳ của từng tag job)")
            return 0
        due = due[:50]                                       # giới hạn mỗi phút, phần còn lại lượt sau
        with ThreadPoolExecutor(max_workers=10) as ex:
            polled = list(ex.map(lambda d: self.ssh_poll(d[3], d[4]), due))
        self.remember_host_keys(timezone.now())
        n = 0
        for (obj, job, key, address, _), r in zip(due, polled):
            if not r["data"]:
                self.log_warning(f"[INVENTORY] {obj} ({address}): SSH {r['error']} · thử lại sau 10 phút", obj)
                cache.set(key, 1, 600)
                continue
            if not commit:
                self.log_info(f"[INVENTORY] {obj}: {inventory.summary(r['data'])} (preview, không ghi)", obj)
                continue
            log = lambda level, msg, o: getattr(self, f"log_{level}")(msg, o)
            try:
                changes = inventory.apply(obj, r["data"], job, log)
            except Exception as exc:                          # một máy lỗi không làm hỏng cả lượt
                self.log_failure(f"[INVENTORY] {obj}: lỗi khi cập nhật NetBox: {exc}", obj)
                cache.set(key, 1, 600)
                continue
            cache.set(key, 1, job.interval * 60)
            n += 1
            self.log_success(f"[INVENTORY] {obj}: {inventory.summary(r['data'])} · "
                             f"{len(changes)} thay đổi{': ' + '; '.join(changes[:8]) if changes else ''}", obj)
        return n

    def addr(self, obj):
        """Địa chỉ kiểm tra đã phân giải: mon_address > nguồn địa chỉ của hồ sơ > Primary IPv4."""
        return self.conf(obj).address

    # -------------------------------------------------------------------
    def collect(self, targets):
        """Mọi kiểu kiểm tra chạy ĐỒNG THỜI (chủ yếu là chờ mạng): ping / TCP / Docker trong một pool lớn, SSH trong
        pool riêng nhỏ hơn (bắt tay mã hoá tốn CPU), SNMP bằng asyncio ở luồng chính trong lúc các pool đang chạy.
        Trước đây các bước chạy lần lượt, ping chờ xong hết mới bắt đầu -> thời gian = tổng các bước.
        auto = thử SNMP trước, máy chưa có SNMP thì lùi về TCP (bật snmpd xong tự có số liệu chi tiết)."""
        results = [None] * len(targets)
        tcp_idx, snmp_idx, docker_idx, icmp_idx, ssh_idx = [], [], [], [], []
        for i, obj in enumerate(targets):
            m = self.conf(obj).method
            {"snmp": snmp_idx, "auto": snmp_idx, "docker": docker_idx, "icmp": icmp_idx,
             "ssh": ssh_idx}.get(m, tcp_idx).append(i)
        for i in icmp_idx:
            results[i] = {"method": "icmp", "ip": self.addr(targets[i])}

        def ssh(obj):
            c = self.conf(obj)
            r = self.ssh_poll(c.address, c.ssh)
            return {"method": "ssh", "ip": c.address, "data": r["data"], "error": r["error"], "ssh": r}

        def tcp(obj):
            ip = self.addr(obj)
            ports = self.conf(obj).ports
            rtts = [tcp_rtt(ip, p) for p in ports]
            return {"method": "tcp", "ip": ip, "ports": ports, "ok": [r is not None for r in rtts], "rtts": rtts}

        def docker(obj):
            res = {"method": "docker", "ip": obj.name, "data": docker_poll(obj.name)}
            if self.conf(obj).origin.get("ports") != "default":   # có khai cổng -> kiểm tra luôn dịch vụ bên trong
                res["tcp"] = tcp(obj)
            return res

        # ping ICMP cho mọi host có địa chỉ IP (container Docker kiểm tra qua Docker API, bỏ qua)
        docker_set = set(docker_idx)
        ping_addr = {i: self.addr(targets[i]) for i in range(len(targets)) if i not in docker_set}
        ping_addr = {i: a for i, a in ping_addr.items() if is_ip(a)}
        with ThreadPoolExecutor(max_workers=IO_WORKERS) as io, ThreadPoolExecutor(max_workers=SSH_WORKERS) as sp:
            f_ping = {i: io.submit(icmp_ping, a) for i, a in ping_addr.items()}
            f_tcp = {i: io.submit(tcp, targets[i]) for i in tcp_idx}
            f_docker = {i: io.submit(docker, targets[i]) for i in docker_idx}
            f_ssh = {i: sp.submit(ssh, targets[i]) for i in ssh_idx}

            if snmp_idx:
                if not HAS_SNMP:
                    self.log_failure("Chưa cài pysnmp trong image (local_requirements.txt) - bỏ qua thiết bị SNMP")
                    for i in snmp_idx:
                        results[i] = {"method": "snmp", "ip": self.addr(targets[i]), "data": None,
                                      "error": "pysnmp is not installed"}
                else:
                    jobs = [(self.addr(targets[i]), self.conf(targets[i]).snmp) for i in snmp_idx]
                    for i, (ip, _), data in zip(snmp_idx, jobs, asyncio.run(snmp_poll_all(jobs))):
                        results[i] = {"method": "snmp", "ip": ip, "data": data}
                # auto: SNMP không trả lời -> kiểm tra TCP thay thế
                fallback = [i for i in snmp_idx if self.conf(targets[i]).method == "auto" and not results[i].get("data")]
                for i, f in [(i, io.submit(tcp, targets[i])) for i in fallback]:
                    results[i] = dict(f.result(), auto=True)

            for futures in (f_tcp, f_docker, f_ssh):
                for i, f in futures.items():
                    results[i] = f.result()
            for i, f in f_ping.items():
                results[i]["icmp"] = f.result()
        return results

    # -------------------------------------------------------------------
    def interfaces_of(self, obj):
        if isinstance(obj, Device):
            return list(Interface.objects.filter(device=obj).select_related("cable"))
        return list(VMInterface.objects.filter(virtual_machine=obj))

    def update_target(self, obj, res, now, now_dt):
        """Dựng trạng thái cơ bản + bộ item (values) rồi giao engine đánh giá trigger -> problem."""
        ip = res["ip"]
        metrics = {"mon_checked": now}
        values = {}

        def put(key, value, name, units="", **extra):
            if value is not None or extra.get("raw") is not None:
                values[key] = {"value": value, "name": name, "units": units, **extra}

        def put_tcp(t):
            for p, rtt in zip(t["ports"], t["rtts"]):
                put(f"tcp.port[{p}]", 1 if rtt is not None else 0, f"TCP port {p}", "state")
            ok = [r for r in t["rtts"] if r is not None]
            if ok:
                put("tcp.rtt", sum(ok) / len(ok), "TCP connect time", "ms")

        if res["method"] == "tcp":
            put_tcp(res)
            failed = [p for p, ok in zip(res["ports"], res["ok"]) if not ok]
            if not failed:
                status, msg = "ok", f"{ip}: TCP {res['ports']} open"
            elif len(failed) < len(res["ports"]):
                status, msg = "ok", f"{ip}: TCP {failed} not responding"
            else:
                status, msg = "down", f"{ip}: TCP {failed} unreachable"
            if res.get("auto"):
                msg += " (auto: no SNMP, TCP check only)"
        elif res["method"] == "icmp":
            icmp = res.get("icmp")
            if icmp is None:
                status, msg = "unknown", f"{ip}: ping unavailable (not IPv4, or the container lacks ICMP permission)"
            elif icmp["ok"]:
                status, msg = "ok", f"{ip}: ping {icmp['rtt']:.1f} ms, loss {icmp['loss']}%"
            else:
                status, msg = "down", f"{ip}: no ping reply"
        elif res["method"] == "docker":
            status, msg = self.docker_status(obj, res, metrics, put, put_tcp)
        elif not res["data"] and res["method"] == "ssh":
            err = res.get("error") or "no data"
            # cổng SSH không tới được = máy down; tới được nhưng đăng nhập / host key lỗi = cấu hình (unknown)
            unreachable = err.startswith("timeout") or "refused" in err or "unreachable" in err.lower()
            status = "down" if unreachable else "unknown"
            msg = f"{ip}: SSH {err}"
            if (res.get("ssh") or {}).get("mismatch"):
                self.log_failure(f"[SECURITY] {ip}: SSH host key đã ĐỔI ({res['ssh']['mismatch']}). Đã từ chối, không "
                                 "gửi thông tin đăng nhập. Nếu máy được cài lại hợp lệ: xoá host key cũ ở "
                                 "Monitor → SSH host keys", obj)
            if unreachable:
                for itf in self.interfaces_of(obj):
                    self._set_link(itf, "down", None)
        elif not res["data"]:
            status, msg = "down", f"{ip}: SNMP timeout ({res.get('error') or 'check snmpd / community / firewall UDP 161'})"
            for itf in self.interfaces_of(obj):          # thiết bị chết -> link của nó coi như down
                self._set_link(itf, "down", None)
        else:
            d = res["data"]
            metrics.update(mon_uptime=fmt_uptime(d["uptime"]), mon_cpu=d["cpu"], mon_mem=d["mem"], mon_disk=d["disk"])
            if isinstance(obj, VirtualMachine):
                self.sync_vm_config(obj, d)
            put("uptime", d["uptime"], "Uptime", "uptime")
            put("cpu", d["cpu"], "CPU utilization", "%")
            put("mem", d["mem"], "Memory utilization", "%")
            for mount, pct in (d.get("disks") or {}).items():
                put(f"disk[{mount}]", pct, f"Disk {mount}: used", "%")
            for name, val in (d.get("temps") or {}).items():
                put(f"temp[{name}]", val, f"Temperature {name}", "°C")
            for name, val in (d.get("fans") or {}).items():
                put(f"fan[{name}]", val, f"Fan {name}", "rpm")
            up = total = 0
            for itf in self.interfaces_of(obj):
                found = d["ifaces"].get(itf.name.lower())
                link = found["status"] if found else "unknown"
                spd = found["speed"] if found else None
                self._set_link(itf, link, spd)
                # chỉ interface đang bật và có cable / đánh dấu connected mới tính là "phải up"
                expected = itf.enabled and (getattr(itf, "cable_id", None) or getattr(itf, "mark_connected", False)
                                            or isinstance(itf, VMInterface))
                if not found:
                    continue
                n = itf.name
                if expected:
                    total += 1
                    up += link == "up"
                    put(f"if.status[{n}]", 1 if link == "up" else 0, f"Interface {n}: Operational status", "state")
                speed_bps = spd * 1_000_000 if spd else None
                put(f"if.in[{n}]", None, f"Interface {n}: Bits received", "bps", raw=found["in"], mult=8,
                    speed=speed_bps, util_key=f"if.in_util[{n}]", util_name=f"Interface {n}: Inbound utilization")
                put(f"if.out[{n}]", None, f"Interface {n}: Bits sent", "bps", raw=found["out"], mult=8,
                    speed=speed_bps, util_key=f"if.out_util[{n}]", util_name=f"Interface {n}: Outbound utilization")
                put(f"if.errors[{n}]", None, f"Interface {n}: Errors", "/min", raw=found["err"], mult=60)
            metrics["mon_ifaces"] = f"{up}/{total} up"
            status, msg = "ok", "OK"

        icmp = res.get("icmp")
        if icmp:
            put("icmp.ping", icmp["ok"], "ICMP ping", "state")
            put("icmp.loss", icmp["loss"], "ICMP packet loss", "%")
            put("icmp.rtt", icmp["rtt"], "ICMP response time", "ms")

        if status == "unknown":                           # không đọc được nguồn dữ liệu -> không đánh giá
            apply(obj, {"mon_status": status, "mon_message": msg}, metrics)
            self.report_host(obj, status, msg, values)
            return

        available = status != "down"
        put("available", 1 if available else 0, "Host availability", "state")
        events, open_problems = self.engine.process(obj, values, available, msg, now_dt)
        self.problem_events += events
        maint = self.engine.maintenance_for(obj)
        if open_problems:
            status = "down" if not available else "warning"
            msg = " · ".join(p.name for p in open_problems[:6]) + (
                f" (+{len(open_problems) - 6})" if len(open_problems) > 6 else "")
        if maint:
            msg = f"[Maintenance: {maint}] {msg}"
        apply(obj, {"mon_status": status, "mon_message": msg[:500]}, metrics)
        self.report_host(obj, status, msg, values, open_problems, maint)

        for kind, p in events:
            if kind == "problem":
                log = self.log_failure if SEVERITY_LEVEL.get(p.severity, 0) >= 4 else self.log_warning
                log(f"PROBLEM [{p.get_severity_display()}] {p.name} · {p.opdata}", obj)
            else:
                self.log_success(f"RESOLVED [{p.get_severity_display()}] {p.name} · duration {p.duration_display}", obj)

    def docker_status(self, obj, res, metrics, put, put_tcp):
        """Container: down nếu không tồn tại / không chạy. Còn lại để trigger quyết định (unhealthy, CPU, cổng...)."""
        d = res["data"]
        if d is None:
            return "unknown", "Docker API unavailable (docker-proxy) - check the docker-proxy container"
        if not d["exists"]:
            return "down", "Container not found (removed / renamed?)"
        if not d["running"]:
            return "down", f"Container {d['state']} (exit code {d['exit_code']})"
        metrics.update(mon_uptime=fmt_uptime(d["uptime"]), mon_cpu=d["cpu"], mon_mem=d["mem"], mon_disk=None)
        if isinstance(obj, VirtualMachine):
            self.sync_vm_config(obj, {"ncpu": d.get("ncpu"), "mem_mb": d.get("mem_limit_mb")})
        put("uptime", d["uptime"], "Uptime", "uptime")
        put("cpu", d["cpu"], "CPU utilization (% of host)", "%")
        put("mem", d["mem"], "Memory utilization (% of limit)", "%")
        put("docker.restarts", d.get("restarts"), "Restart count", "")
        if d["health"] in ("healthy", "unhealthy"):
            put("docker.health", 1 if d["health"] == "healthy" else 0, "Docker healthcheck", "state")
        if res.get("tcp"):
            put_tcp(res["tcp"])
        return "ok", "Running" + (f" · health {d['health']}" if d["health"] else "")

    def sync_vm_config(self, vm, d):
        """vCPU / Memory / Disk của VM lấy theo SNMP (máy thật là nguồn đúng). Chỉ save khi khác -> có changelog."""
        new = {"vcpus": d.get("ncpu"), "memory": d.get("mem_mb")}
        if not vm.virtualdisks.exists():        # đã khai Virtual disk thì NetBox tự cộng, không ghi đè
            new["disk"] = d.get("disk_mb")
        diff = {k: v for k, v in new.items() if v and getattr(vm, k) != v}
        if diff:
            vm.snapshot()
            for k, v in diff.items():
                setattr(vm, k, v)
            vm.save()
            self.log_info("Đồng bộ cấu hình từ máy thật (SNMP/SSH): " + ", ".join(f"{k}={v}" for k, v in diff.items()), vm)

    def _set_link(self, itf, link, speed):
        tracked = {"mon_link": link}
        metrics = {"mon_speed": speed} if speed is not None else None
        apply(itf, tracked, metrics)

    # -------------------------------------------------------------------
    def update_cables(self, targets):
        """Cable: down nếu có đầu interface down; up nếu các đầu biết được đều up."""
        dev_ids = [o.pk for o in targets if isinstance(o, Device)]
        if not dev_ids:
            return 0
        itf_ct = ContentType.objects.get_for_model(Interface)
        itf_ids = Interface.objects.filter(device_id__in=dev_ids, cable__isnull=False).values_list("pk", flat=True)
        cable_ids = CableTermination.objects.filter(termination_type=itf_ct, termination_id__in=list(itf_ids)) \
            .values_list("cable_id", flat=True).distinct()
        count = 0
        for cable in Cable.objects.filter(pk__in=list(cable_ids)):
            ends = []
            for side, terms in (("A", cable.a_terminations), ("B", cable.b_terminations)):
                for t in terms:
                    if isinstance(t, Interface):
                        t.refresh_from_db(fields=["custom_field_data"])
                        ends.append((side, t, t.custom_field_data.get("mon_link") or "unknown"))
            links = [s for _, _, s in ends]
            if "down" in links:
                link = "down"
            elif "up" in links:
                link = "up"
            else:
                continue
            msg = " · ".join(f"{side}: {t.device}/{t.name} {s}" for side, t, s in ends)
            old = apply(cable, {"mon_link": link, "mon_message": msg})
            self._event(cable, old, link, msg)
            (self.log_success if link == "up" else self.log_failure)(f"[{LABEL[link]}] Cable {cable} · {msg}", cable)
            count += 1
        return count

    # -------------------------------------------------------------------
    def rollup(self, targets):
        """Virtual chassis / Cluster = trạng thái xấu nhất của Device/VM thành viên.
        (Site / Location / Rack không còn trạng thái giám sát riêng.)"""
        groups = defaultdict(list)          # parent -> [con]
        count = 0
        for obj in targets:
            for parent in self.parents(obj):
                groups[parent].append(obj)
        for parent, children in groups.items():
            st = [c.custom_field_data.get("mon_status") for c in children]
            status = worst(st)
            if not status:
                continue
            cnt = Counter(st)
            bad = [str(c) for c in children if c.custom_field_data.get("mon_status") in ("down", "warning")]
            msg = f"{cnt.get('ok', 0)} OK · {cnt.get('warning', 0)} warning · {cnt.get('down', 0)} down"
            if bad:
                msg += " → " + ", ".join(sorted(set(bad))[:6])
            old = apply(parent, {"mon_status": status, "mon_message": msg})
            self._event(parent, old, status, msg)
            log = {"ok": self.log_success, "warning": self.log_warning, "down": self.log_failure}[status]
            log(f"[{LABEL[status]}] {parent._meta.verbose_name.title()} {parent} · {msg}", parent)
            count += 1
        return count

    @staticmethod
    def parents(obj):
        out = []
        if isinstance(obj, Device):
            out = [obj.virtual_chassis, obj.cluster]
        else:
            out = [obj.cluster]
        return [p for p in out if p is not None]

    # -------------------------------------------------------------------
    def _event(self, obj, old, new, msg):
        old = old or "unknown"
        if old == new or (old == "unknown" and new in ("ok", "up")):
            return                              # không đổi, hoặc lần đầu ghi nhận bình thường
        self.events.append((obj, old, new, msg))
        log = self.log_failure if new == "down" else self.log_warning if new == "warning" else self.log_success
        log(f"{LABEL.get(old, old)} → {LABEL.get(new, new)} · {msg}", obj)
