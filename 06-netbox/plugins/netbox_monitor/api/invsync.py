"""API riêng cho inventory collector (user sync-bot). Chỉ 2 điểm vào:

POST /api/plugins/monitor/inventory/claim/              -> nhận lần chạy + cấu hình (hoặc run = null)
POST /api/plugins/monitor/inventory/runs/<id>/result/   -> gửi kết quả lần chạy

Quyền: netbox_monitor.change_inventoryrun (+ token có write_enabled). Không có secret nào đi qua API này.
"""
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .. import invsync
from ..models import InventoryChange, InventoryDecision, InventoryRun, InventorySource

MAX_CHANGES = 20000
STATUS_OK = {c for c, _ in InventoryChange.STATUS}


class _CollectorAPI(APIView):
    permission_classes = [IsAuthenticated]

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        from rest_framework.exceptions import PermissionDenied
        token = getattr(request, 'auth', None)
        if token is not None and not getattr(token, 'write_enabled', True):
            raise PermissionDenied('Token is read-only.')
        if not request.user.has_perm('netbox_monitor.change_inventoryrun'):
            raise PermissionDenied('Needs netbox_monitor.change_inventoryrun.')


class ClaimView(_CollectorAPI):
    def post(self, request):
        data = invsync.claim(version=(request.data or {}).get('version', ''))
        return Response(data or {'run': None})


class ResultView(_CollectorAPI):
    def post(self, request, pk):
        run = get_object_or_404(InventoryRun, pk=pk)
        d = request.data or {}
        status = d.get('status') if d.get('status') in ('done', 'failed', 'aborted') else 'failed'
        now = timezone.now()
        with transaction.atomic():
            InventoryRun.objects.filter(pk=run.pk).update(
                status=status, finished=parse_datetime(str(d.get('finished') or '')) or now,
                counts=d.get('counts') or {}, source_results=d.get('source_results') or {},
                touched=int(d.get('touched') or 0), writes=int(d.get('writes') or 0),
                message=str(d.get('message') or '')[:500], report=str(d.get('report') or '')[:2_000_000],
                log=str(d.get('log') or '')[-2_000_000:])
            rows = []
            for c in (d.get('changes') or [])[:MAX_CHANGES]:
                if c.get('status') not in STATUS_OK:
                    continue
                rows.append(InventoryChange(
                    run=run, change_id=str(c.get('id', ''))[:40], kind=str(c.get('kind', ''))[:30],
                    action=str(c.get('action', ''))[:10], object_type=str(c.get('object', ''))[:60],
                    key=str(c.get('key', ''))[:200], summary=str(c.get('summary', ''))[:1000],
                    status=c['status'], error=str(c.get('error') or '')[:500]))
            InventoryChange.objects.filter(run=run).delete()
            InventoryChange.objects.bulk_create(rows, batch_size=1000)
            for sid, r in (d.get('source_results') or {}).items():
                if str(sid).isdigit():
                    InventorySource.objects.filter(pk=int(sid)).update(
                        last_status=str(r.get('status', ''))[:10], last_message=str(r.get('message', ''))[:500],
                        last_run_at=now, last_counts=r.get('counts') or {})
            # quyết định "approved" đã được áp dụng ở lần chạy này -> đánh dấu đã dùng
            for kind, key in d.get('consumed') or []:
                InventoryDecision.objects.filter(kind=kind, key=key, decision='approved',
                                                 consumed_run__isnull=True).update(consumed_run=run)
        return Response({'ok': True, 'changes': len(rows)})
