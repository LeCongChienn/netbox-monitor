"""Engine giám sát: script HealthCheck thu thập số liệu, engine lo phần còn lại (giống Zabbix server).

    eng = Engine()
    events, open_problems = eng.process(host, values, available, opdata, now)   # mỗi host
    eng.notify(events + eng.repeats(now))                                          # cuối lần chạy
    eng.housekeeping(now)

values = {item_key: {"value": số | None, "name": "...", "units": "%"|"bps"|"ms"|"state"|"uptime"|...,
                     "raw": bộ đếm (tuỳ chọn, tính tốc độ = Δraw/Δt*mult), "mult": 1,
                     "speed": bps (tuỳ chọn, cho item tốc độ -> tạo thêm item util_key = % băng thông),
                     "util_key": "...", "util_name": "..."}}
"""
import json
import os
import urllib.request
from collections import defaultdict
from datetime import timedelta

from django.conf import settings
from django.contrib.contenttypes.models import ContentType
from django.core.mail import send_mail
from django.utils import timezone

from dcim.models import Device, Location, Rack, VirtualChassis
from netbox.plugins import get_plugin_config
from tenancy.models import ContactAssignment
from virtualization.models import Cluster, VirtualMachine

from .choices import MaintenanceModeChoices, OPERATOR_FUNC, OperatorChoices, SEVERITY_LEVEL, SeverityChoices
from .models import Action, History, Item, Maintenance, MonitorTemplate, Problem, Trend, Trigger, WebCheck
from .utils import fmt_value, key_component, key_matches

BASE_URL = os.environ.get('NETBOX_BASE_URL', 'http://localhost:8888').rstrip('/')   # link trong email/Telegram: đặt đúng địa chỉ người dùng mở NetBox
TELEGRAM_TOKEN = os.environ.get('TELEGRAM_BOT_TOKEN', '')
EXTERNAL_PREFIX = 'zabbix:'       # problem kéo từ Zabbix: engine không tự đóng, zabbix.py quản lý


def cfg(name, default):
    return get_plugin_config('netbox_monitor', name, default)


def _esc(text):
    return str(text).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def _post_json(url, payload, timeout=10):
    req = urllib.request.Request(url, data=json.dumps(payload, ensure_ascii=False).encode(),
                                 headers={'Content-Type': 'application/json', 'User-Agent': 'NetBox-Monitor/2'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def host_parents(obj):
    """Cha của host để tìm contact / bảo trì: VC, rack, location, site, cluster."""
    if isinstance(obj, Device):
        out = [obj.virtual_chassis, obj.rack, obj.location, obj.site, obj.cluster]
    elif isinstance(obj, VirtualMachine):
        out = [obj.cluster, obj.site]
    elif isinstance(obj, WebCheck):
        h = obj.host
        out = ([h] + host_parents(h)) if h else []
    else:
        out = []
    return [p for p in out if p is not None]


def contact_chain(obj):
    chain = [obj] + host_parents(obj)
    if isinstance(obj, WebCheck):
        chain = chain[1:]          # WebCheck không gắn contact được -> bắt đầu từ host của nó
    for p in list(chain):
        if isinstance(p, Rack):
            chain += [x for x in (p.location, p.site) if x]
        elif isinstance(p, Location):
            chain += list(p.get_ancestors()) + [p.site]
        elif isinstance(p, Cluster):
            chain += [x for x in (getattr(p, '_location', None), getattr(p, '_site', None)) if x]
        elif isinstance(p, VirtualChassis):
            pass
    seen, out = set(), []
    for p in chain:
        k = (type(p), p.pk)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


class TagMaintenance:
    """Bảo trì sinh từ Tag job Maintenance: cùng giao diện với Maintenance (mode, str) cho engine / báo cáo."""

    end = None                          # không có giờ kết thúc: hết khi gỡ tag

    def __init__(self, job):
        self.job = job
        self.mode = job.maintenance_mode
        self.pk = None

    def get_mode_display(self):
        return {c[0]: c[1] for c in MaintenanceModeChoices.CHOICES}.get(self.mode, self.mode)

    def __str__(self):
        return f'tag {self.job.tag}'

    def get_absolute_url(self):
        return self.job.get_absolute_url()


class Engine:
    def __init__(self, resolver=None):
        self._resolver = resolver       # mapping.Resolver: template áp thêm theo Hồ sơ giám sát
        self.ct = {m: ContentType.objects.get_for_model(m) for m in (Device, VirtualMachine, WebCheck)}
        self._load_templates()
        now = timezone.now()
        self.maintenances = list(Maintenance.objects.filter(start__lte=now, end__gte=now)
                                 .prefetch_related('devices', 'virtual_machines', 'sites', 'clusters'))
        for m in self.maintenances:
            m._dev = {x.pk for x in m.devices.all()}
            m._vm = {x.pk for x in m.virtual_machines.all()}
            m._site = {x.pk for x in m.sites.all()}
            m._cluster = {x.pk for x in m.clusters.all()}
        self.log = []                   # (level, message, obj) để script ghi vào job log

    # ------------------------------------------------------------------ cấu hình trigger
    def _load_templates(self):
        self.templates = list(MonitorTemplate.objects.prefetch_related(
            'platforms', 'roles', 'match_tags', 'devices', 'virtual_machines', 'web_checks'))
        for t in self.templates:
            t._plat = {x.pk for x in t.platforms.all()}
            t._role = {x.pk for x in t.roles.all()}
            t._tag = {x.pk for x in t.match_tags.all()}
            t._dev = {x.pk for x in t.devices.all()}
            t._vm = {x.pk for x in t.virtual_machines.all()}
            t._web = {x.pk for x in t.web_checks.all()}
        self.template_triggers = defaultdict(list)
        self.host_triggers = defaultdict(list)
        for trig in Trigger.objects.all():
            if trig.template_id:
                self.template_triggers[trig.template_id].append(trig)
            elif trig.device_id:
                self.host_triggers[(Device, trig.device_id)].append(trig)
            elif trig.virtual_machine_id:
                self.host_triggers[(VirtualMachine, trig.virtual_machine_id)].append(trig)
            elif trig.web_check_id:
                self.host_triggers[(WebCheck, trig.web_check_id)].append(trig)

    def templates_for(self, host):
        own = {Device: '_dev', VirtualMachine: '_vm', WebCheck: '_web'}[type(host)]
        tag_ids = {t.pk for t in host.tags.all()}
        platform_id, role_id = getattr(host, 'platform_id', None), getattr(host, 'role_id', None)
        if self._resolver is None:
            from .mapping import Resolver
            self._resolver = Resolver()
        from_profile = set(self._resolver.templates_for(host))
        out = []
        for t in self.templates:
            if (t.apply_to_all or host.pk in getattr(t, own) or t.pk in from_profile
                    or (platform_id and platform_id in t._plat)
                    or (role_id and role_id in t._role)
                    or (tag_ids & t._tag)):
                out.append(t)
        return out

    def triggers_for(self, host):
        """Trigger của các template áp cho host + trigger riêng của host.
        Trigger riêng có cùng item key sẽ THAY THẾ trigger template (tắt trigger riêng = tắt luôn trên host)."""
        own = self.host_triggers.get((type(host), host.pk), [])
        own_keys = {t.item_key for t in own}
        out = [t for tpl in self.templates_for(host) for t in self.template_triggers.get(tpl.pk, [])
               if t.item_key not in own_keys]
        return [t for t in out + own if t.enabled]

    def maintenance_for(self, host):
        if isinstance(host, WebCheck):          # web check theo bảo trì của máy chủ chạy dịch vụ
            return self.maintenance_for(host.host) if host.host else None
        is_dev = isinstance(host, Device)
        for m in self.maintenances:
            if ((is_dev and host.pk in m._dev) or (not is_dev and host.pk in m._vm)
                    or (host.site_id and host.site_id in m._site)
                    or (getattr(host, 'cluster_id', None) and host.cluster_id in m._cluster)):
                return m
        # Tag job Maintenance: gắn tag = đang bảo trì, gỡ tag = hết (không cần khung giờ)
        if self._resolver is None:
            from .mapping import Resolver
            self._resolver = Resolver()
        jobs = self._resolver.jobs_of_type(host, 'maintenance')
        if jobs:
            return TagMaintenance(jobs[0])
        return None

    # ------------------------------------------------------------------ ghi số liệu
    def record(self, host, values, now):
        ct = self.ct[type(host)]
        items = {i.key: i for i in Item.objects.filter(object_type=ct, object_id=host.pk)}
        new, changed, samples = [], [], []

        def put(key, name, units, value, raw=None, mult=1):
            item = items.get(key)
            if item is None:
                item = Item(object_type=ct, object_id=host.pk, key=key)
                items[key] = item
                new.append(item)
            elif item not in changed and item.pk:
                changed.append(item)
            item.name, item.units = (name or key)[:200], units or ''
            if raw is not None:                         # counter -> tốc độ theo thời gian
                raw = float(raw)
                value = None
                if item.last_raw is not None and item.last_clock and raw >= item.last_raw:
                    dt = (now - item.last_clock).total_seconds()
                    if dt > 0:
                        value = (raw - item.last_raw) / dt * mult
                item.last_raw = raw
            item.last_clock = now
            if value is not None:
                item.prev_value, item.last_value = item.last_value, float(value)
                samples.append((item, float(value)))
            return value

        for key, spec in values.items():
            if spec.get('value') is None and spec.get('raw') is None:
                continue
            v = put(key, spec.get('name'), spec.get('units'), spec.get('value'), spec.get('raw'), spec.get('mult', 1))
            if spec.get('util_key') and spec.get('speed') and v is not None:
                put(spec['util_key'], spec.get('util_name'), '%', min(100.0, v * 100 / spec['speed']))

        Item.objects.bulk_create(new)
        if changed:
            Item.objects.bulk_update(changed, ['name', 'units', 'last_value', 'prev_value', 'last_raw', 'last_clock'])
        if samples:
            History.objects.bulk_create([History(item=i, clock=now, value=v) for i, v in samples])
            hour = now.replace(minute=0, second=0, microsecond=0)
            trends = {t.item_id: t for t in Trend.objects.filter(item__in=[i for i, _ in samples], clock=hour)}
            t_new, t_upd = [], []
            for item, v in samples:
                t = trends.get(item.pk)
                if t is None:
                    t_new.append(Trend(item=item, clock=hour, value_min=v, value_max=v, value_sum=v, num=1))
                else:
                    t.value_min, t.value_max = min(t.value_min, v), max(t.value_max, v)
                    t.value_sum += v
                    t.num += 1
                    t_upd.append(t)
            Trend.objects.bulk_create(t_new)
            if t_upd:
                Trend.objects.bulk_update(t_upd, ['value_min', 'value_max', 'value_sum', 'num'])
        return items

    # ------------------------------------------------------------------ trigger -> problem
    @staticmethod
    def _cond(trig, v):
        return OPERATOR_FUNC[trig.operator](v, trig.threshold)

    def _firing(self, trig, item, now):
        # giá trị hiện tại (cũng nằm trong History) chưa vượt ngưỡng -> chắc chắn chưa firing, khỏi đọc History.
        # Máy bình thường gần như không phát sinh truy vấn nào ở đây (trước: mỗi trigger x item x phút một truy vấn).
        if not self._cond(trig, item.last_value):
            return False
        if not trig.duration:
            return True
        since = now - timedelta(minutes=trig.duration)
        vals = list(History.objects.filter(item=item, clock__gt=since).values_list('value', flat=True))
        return len(vals) >= max(1, trig.duration - 1) and all(self._cond(trig, v) for v in vals)

    def _recovered(self, trig, v):
        rt = trig.recovery_threshold
        if rt is not None:
            if trig.operator in (OperatorChoices.GT, OperatorChoices.GE):
                return v < rt
            if trig.operator in (OperatorChoices.LT, OperatorChoices.LE):
                return v > rt
        return not self._cond(trig, v)

    @staticmethod
    def _render(trig, host, key, item):
        comp = key_component(key)
        return (trig.name.replace('{key}', comp or key)
                .replace('{value}', fmt_value(item.last_value, item.units))
                .replace('{threshold}', fmt_value(trig.threshold, item.units))
                .replace('{host}', str(host)))[:300]

    def process(self, host, values, available, opdata, now):
        """Ghi số liệu + đánh giá trigger. Trả về (events, problem đang mở).
        events = [("problem"|"recovery", Problem)]."""
        items = self.record(host, values, now)
        ct = self.ct[type(host)]
        maint = self.maintenance_for(host)
        open_p = {(p.trigger_id, p.item_key): p for p in
                  Problem.objects.filter(object_type=ct, object_id=host.pk, resolved__isnull=True)
                  .exclude(item_key__startswith=EXTERNAL_PREFIX)}
        events, seen = [], set()

        for trig in self.triggers_for(host):
            if not available and trig.item_key != 'available':
                # host mất kết nối: không có số liệu mới -> giữ nguyên problem cũ (phụ thuộc availability)
                seen.update(k for k in open_p if k[0] == trig.pk)
                continue
            for key, item in items.items():
                if item.last_clock != now or item.last_value is None or not key_matches(trig.item_key, key):
                    continue
                k = (trig.pk, key)
                prob = open_p.get(k)
                if prob is not None:
                    seen.add(k)
                    if self._recovered(trig, item.last_value):
                        self._resolve(prob, now, item.last_value)
                        events.append(('recovery', prob))
                    elif prob.last_value != item.last_value:
                        Problem.objects.filter(pk=prob.pk).update(last_value=item.last_value)
                    continue
                if maint and maint.mode == MaintenanceModeChoices.SILENT:
                    continue
                if self._firing(trig, item, now):
                    prob = Problem(
                        trigger=trig, object_type=ct, object_id=host.pk, object_repr=str(host)[:200],
                        item_key=key, name=self._render(trig, host, key, item), severity=trig.severity,
                        value=item.last_value, last_value=item.last_value, started=now,
                        opdata=(opdata if key == 'available' else
                                f'{item.name}: {fmt_value(item.last_value, item.units)}')[:300],
                        in_maintenance=maint is not None,
                    )
                    prob.save()
                    open_p[k] = prob
                    seen.add(k)
                    events.append(('problem', prob))

        # problem mà trigger đã bị xoá / tắt / item không còn dữ liệu -> đóng
        for k, prob in open_p.items():
            if k not in seen:
                self._resolve(prob, now, None, note='trigger disabled or item has no data')
                events.append(('recovery', prob))
        still = [p for p in open_p.values() if p.resolved is None]
        still.sort(key=lambda p: -p.level)
        return events, still

    @staticmethod
    def _resolve(prob, now, value, note=''):
        prob.snapshot()
        prob.resolved = now
        if value is not None:
            prob.last_value = value
        if note:
            prob.opdata = (prob.opdata + f' · auto-closed: {note}')[:300]
        prob.save()

    # ------------------------------------------------------------------ gửi email
    def repeats(self, now):
        """Problem đang mở, chưa acknowledge, đã gửi mail và quá thời gian nhắc lại của action."""
        out = []
        actions = [a for a in Action.objects.filter(enabled=True, repeat_minutes__gt=0)]
        if not actions:
            return out
        min_rep = min(a.repeat_minutes for a in actions)
        for p in Problem.objects.filter(resolved__isnull=True, acknowledged=False, in_maintenance=False,
                                        notified_at__lte=now - timedelta(minutes=min_rep)):
            out.append(('repeat', p))
        return out

    @staticmethod
    def recipients(action, prob):
        emails = set(action.email_list)
        host = prob.object
        if action.contact_role_id and host is not None:
            for o in contact_chain(host):
                ct = ContentType.objects.get_for_model(o)
                found = {a.contact.email for a in ContactAssignment.objects.filter(
                    object_type_id=ct.pk, object_id=o.pk, role_id=action.contact_role_id).select_related('contact')
                    if a.contact.email}
                if found:
                    emails |= found
                    break
        return emails

    LABEL = {'problem': 'PROBLEM', 'recovery': 'RESOLVED', 'repeat': 'REMINDER'}
    ICON = {'problem': '🔺', 'recovery': '✅', 'repeat': '🔁'}

    def _matches(self, action, kind, prob, now):
        if prob.in_maintenance:
            return False
        if SEVERITY_LEVEL.get(prob.severity, 0) < SEVERITY_LEVEL.get(action.min_severity, 0):
            return False
        if kind == 'recovery' and (not action.notify_recovery or not prob.notified_at):
            return False
        if kind == 'repeat' and (not action.repeat_minutes or prob.notified_at is None
                                 or now - prob.notified_at < timedelta(minutes=action.repeat_minutes)):
            return False
        return True

    def _lines(self, kind, p):
        return [
            f'[{self.LABEL[kind]}] [{p.get_severity_display()}] {p.object_repr}: {p.name}',
            f'  Started: {timezone.localtime(p.started).strftime("%Y-%m-%d %H:%M:%S")}'
            + (f' · resolved: {timezone.localtime(p.resolved).strftime("%H:%M:%S")}'
               f' · duration {p.duration_display}' if p.resolved else f' · ongoing {p.duration_display}'),
            f'  {p.opdata}' if p.opdata else '',
            f'  {BASE_URL}{p.get_absolute_url()}',
            '',
        ]

    def notify(self, events, now):
        """Gửi thông báo theo từng Action: email (gom theo người nhận), Telegram, webhook."""
        if not events:
            return
        actions = list(Action.objects.filter(enabled=True))
        if not actions:
            return
        per_mail = defaultdict(dict)
        sent = set()
        for a in actions:
            evs = [(k, p) for k, p in events if self._matches(a, k, p, now)]
            if not evs:
                continue
            delivered = False
            if a.send_email:
                emails = set()
                for k, p in evs:
                    rcpt = self.recipients(a, p)
                    if not rcpt and not (a.telegram_list or a.webhook_url):
                        self.log.append(('warning', f'Action "{a}": không tìm thấy người nhận email cho {p}', None))
                    for e in rcpt:
                        per_mail[e][(k, p.pk)] = (k, p)
                    emails |= rcpt
            if a.telegram_list:
                delivered |= self._telegram(a, evs)
            if a.webhook_url:
                delivered |= self._webhook(a, evs, now)
            if delivered:
                sent.update(p.pk for k, p in evs if k != 'recovery')
        sent |= self._send_emails(per_mail, now)
        if sent:
            Problem.objects.filter(pk__in=sent).update(notified_at=now)

    def _send_emails(self, per_mail, now):
        sent = set()
        if not per_mail:
            return sent
        if not settings.EMAIL.get('USERNAME') or not settings.SERVER_EMAIL:
            n = len({k for m in per_mail.values() for k in m})
            self.log.append(('warning', f'Có {n} thông báo email cần gửi nhưng chưa cấu hình EMAIL_* trong .env', None))
            return sent
        stamp = timezone.localtime(now).strftime('%Y-%m-%d %H:%M:%S')
        for email, evs in per_mail.items():
            evs = sorted(evs.values(), key=lambda e: (e[0] == 'recovery', -e[1].level))
            first_kind, first = evs[0]
            if len(evs) == 1:
                subject = f'[{self.LABEL[first_kind]}] [{first.get_severity_display()}] {first.object_repr}: {first.name}'
            else:
                n_bad = sum(1 for k, _ in evs if k != 'recovery')
                subject = f'[NetBox monitor] {n_bad} problems, {len(evs) - n_bad} resolved'
            lines = [f'Time: {stamp}', '']
            for kind, p in evs:
                lines += self._lines(kind, p)
            try:
                send_mail(subject[:250], '\n'.join(lines), settings.SERVER_EMAIL, [email], fail_silently=False)
                self.log.append(('info', f'Đã gửi email {len(evs)} thông báo tới {email}', None))
                sent.update(p.pk for k, p in evs if k != 'recovery')
            except Exception as exc:
                self.log.append(('failure', f'Gửi email tới {email} lỗi: {exc}', None))
        return sent

    def _telegram(self, action, evs):
        if not TELEGRAM_TOKEN:
            self.log.append(('warning', f'Action "{action}" có Telegram nhưng chưa đặt TELEGRAM_BOT_TOKEN trong .env', None))
            return False
        evs = sorted(evs, key=lambda e: (e[0] == 'recovery', -e[1].level))
        parts = []
        for kind, p in evs:
            parts.append(f'{self.ICON[kind]} <b>{self.LABEL[kind]}</b> [{p.get_severity_display()}]\n'
                         f'<b>{_esc(p.object_repr)}</b>: {_esc(p.name)}\n'
                         + (f'{_esc(p.opdata)}\n' if p.opdata else '')
                         + (f'Duration {p.duration_display}\n' if p.resolved else '')
                         + f'<a href="{BASE_URL}{p.get_absolute_url()}">Open in NetBox</a>')
        text = '\n\n'.join(parts)[:4000]
        ok = False
        for chat in action.telegram_list:
            try:
                _post_json(f'https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage',
                           {'chat_id': chat, 'text': text, 'parse_mode': 'HTML', 'disable_web_page_preview': True})
                self.log.append(('info', f'Đã gửi Telegram {len(evs)} thông báo tới chat {chat}', None))
                ok = True
            except Exception as exc:
                self.log.append(('failure', f'Gửi Telegram tới chat {chat} lỗi: {exc}', None))
        return ok

    def _webhook(self, action, evs, now):
        payload = {
            'source': 'netbox_monitor', 'action': action.name, 'time': now.isoformat(),
            'text': '\n'.join(f'[{self.LABEL[k]}] [{p.get_severity_display()}] {p.object_repr}: {p.name}'
                              for k, p in evs),
            'events': [{
                'event': k, 'id': p.pk, 'name': p.name, 'severity': p.severity, 'host': p.object_repr,
                'item_key': p.item_key, 'opdata': p.opdata, 'started': p.started.isoformat(),
                'resolved': p.resolved.isoformat() if p.resolved else None, 'acknowledged': p.acknowledged,
                'url': f'{BASE_URL}{p.get_absolute_url()}',
            } for k, p in evs],
        }
        try:
            _post_json(action.webhook_url, payload)
            self.log.append(('info', f'Đã gọi webhook của action "{action}" ({len(evs)} sự kiện)', None))
            return True
        except Exception as exc:
            self.log.append(('failure', f'Webhook của action "{action}" lỗi: {exc}', None))
            return False

    # ------------------------------------------------------------------ dọn dẹp
    def housekeeping(self, now):
        History.objects.filter(clock__lt=now - timedelta(days=cfg('history_days', 2))).delete()
        Trend.objects.filter(clock__lt=now - timedelta(days=cfg('trend_days', 90))).delete()
        Problem.objects.filter(resolved__lt=now - timedelta(days=cfg('problem_days', 90))).delete()
        # item không còn số liệu (máy bị gỡ giám sát / interface bị xoá) -> xoá, kéo theo history + trend của nó
        Item.objects.filter(last_clock__lt=now - timedelta(days=cfg('item_days', 7))).delete()
