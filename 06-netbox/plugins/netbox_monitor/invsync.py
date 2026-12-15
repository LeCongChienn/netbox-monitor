"""Inventory sync — phần dùng chung giữa giao diện và API cho collector.

Luồng: người dùng bấm Run (hoặc lịch đến hạn) -> InventoryRun(status=queued). Collector (10-collector, container
riêng, user sync-bot) gọi POST /api/plugins/monitor/inventory/claim/ mỗi ~30 s: nhận lần chạy + cấu hình (nguồn,
chính sách, quyết định duyệt), thu thập CHỈ ĐỌC, ghi NetBox qua REST API rồi POST kết quả về .../result/.
NetBox không bao giờ kết nối tới vCenter / Proxmox / BMC và không biết mật khẩu của chúng.
"""
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import InventoryDecision, InventoryRun, InventorySettings, InventorySource

STUCK_RUNNING = timedelta(hours=3)
STUCK_QUEUED = timedelta(hours=24)


def queue_run(user, mode, sources=None, trigger='manual'):
    """Tạo lần chạy mới (hoặc trả lần chạy giống hệt đang chờ). Trả (run, created)."""
    ids = sorted(s.pk for s in sources or [])
    for run in InventoryRun.objects.filter(status='queued', mode=mode).prefetch_related('sources'):
        if sorted(s.pk for s in run.sources.all()) == ids:
            return run, False
    run = InventoryRun(mode=mode, trigger=trigger, requested_by=user)
    run.save()
    if ids:
        run.sources.set(ids)
    return run, True


def housekeeping(now=None):
    now = now or timezone.now()
    InventoryRun.objects.filter(status='running', started__lt=now - STUCK_RUNNING).update(
        status='aborted', finished=now, message='Collector stopped responding (no result after 3 h)')
    InventoryRun.objects.filter(status='queued', created__lt=now - STUCK_QUEUED).update(
        status='aborted', finished=now, message='Not picked up within 24 h (collector offline?)')


def schedule_due(s, now=None):
    now = now or timezone.now()
    if s.schedule == 'off' or (s.schedule == 'apply' and not s.allow_apply):
        return False
    if InventoryRun.objects.filter(status__in=('queued', 'running')).exists():
        return False
    last = s.last_scheduled
    if s.schedule_interval >= 24:
        local = timezone.localtime(now)
        return local.hour >= s.schedule_hour and (last is None or timezone.localtime(last).date() < local.date())
    return last is None or now - last >= timedelta(hours=s.schedule_interval)


def _slug(obj, default=None):
    return obj.slug if obj else default


def control_payload(s):
    sources = []
    for src in InventorySource.objects.filter(enabled=True).select_related('site'):
        sources.append({
            'id': src.pk, 'name': src.name, 'kind': src.kind, 'address': src.address, 'port': src.port,
            'verify_tls': src.verify_tls, 'username': src.username, 'token_id': src.token_id,
            'password_secret': src.password_secret, 'site': _slug(src.site), 'delay': src.delay,
            'timeout': src.timeout, 'guest_agent': src.guest_agent, 'domain': src.domain,
        })
    dec = {'approved': [], 'rejected': []}
    for d in InventoryDecision.objects.filter(consumed_run__isnull=True).values_list('decision', 'kind', 'key'):
        dec[d[0]].append([d[1], d[2]])
    return {
        'settings': {
            'allow_apply': s.allow_apply, 'stale_after': s.stale_after,
            'exclude': [x.strip() for x in (s.exclude or '').splitlines() if x.strip()],
            'policy': s.effective_policy(),
            'defaults': {'site': _slug(s.default_site), 'server_role': _slug(s.server_role, 'server'),
                         'chassis_role': _slug(s.chassis_role, 'blade-chassis'), 'vm_role': _slug(s.vm_role),
                         'tenant': _slug(s.tenant)},
        },
        'sources': sources,
        'decisions': dec,
    }


def claim(version=''):
    """Collector hỏi việc: ghi heartbeat, dọn lần chạy treo, tạo lần chạy theo lịch, nhận 1 lần chạy đang chờ."""
    now = timezone.now()
    s = InventorySettings.load()
    InventorySettings.objects.filter(pk=s.pk).update(heartbeat=now, collector_version=str(version)[:50])
    housekeeping(now)
    if schedule_due(s, now):
        queue_run(None, s.schedule, trigger='schedule')
        InventorySettings.objects.filter(pk=s.pk).update(last_scheduled=now)
    with transaction.atomic():
        run = (InventoryRun.objects.select_for_update(skip_locked=True).filter(status='queued')
               .order_by('created').first())
        if run is None:
            return None
        if run.mode == 'apply' and not s.allow_apply:
            InventoryRun.objects.filter(pk=run.pk).update(
                status='aborted', finished=now, message='Writing to NetBox is disabled in Inventory settings')
            return None
        InventoryRun.objects.filter(pk=run.pk).update(status='running', started=now)
    return {'run': {'id': run.pk, 'mode': run.mode, 'sources': list(run.sources.values_list('pk', flat=True))},
            **control_payload(s)}


def pending_changes(queryset):
    """Thay đổi đang chờ duyệt: (kind, key) mà bản ghi MỚI NHẤT (lần chạy gần nhất có nhắc tới nó, bỏ qua lần
    chạy test) vẫn là 'pending' và chưa có quyết định đang chờ áp dụng; trong 14 ngày gần đây."""
    from .models import InventoryChange
    since = timezone.now() - timedelta(days=14)
    decided = set(InventoryDecision.objects.filter(consumed_run__isnull=True).values_list('kind', 'key'))
    recent = InventoryChange.objects.filter(run__created__gte=since).exclude(run__mode='test')
    pend_keys = set(recent.filter(status='pending').values_list('key', flat=True))
    latest = {}
    for pk, kind, key, status in (recent.filter(key__in=pend_keys).order_by('-run__created', 'pk')
                                  .values_list('pk', 'kind', 'key', 'status')):
        k = (kind, key)
        if k not in latest:
            latest[k] = (pk, status)
    keep = [pk for k, (pk, status) in latest.items() if status == 'pending' and k not in decided]
    return queryset.filter(pk__in=keep).select_related('run').order_by('kind', 'summary')
