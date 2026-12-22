# Clear data: chọn nhóm dữ liệu -> Preview (job nền chạy thử rồi huỷ) -> gõ CLEAR -> job nền xoá + lưu bản sao.
# Tab History & rollback: khôi phục một lần clear (đúng khoá chính cũ, job nền) hoặc xoá bản sao.
# Chạy trên netbox-worker vì xoá / khôi phục hàng nghìn đối tượng có thể quá giới hạn 120 s của gunicorn.
# Chỉ superuser: xoá dữ liệu hàng loạt vượt qua quyền theo từng đối tượng của NetBox.
from django.contrib import messages
from django.contrib.auth.mixins import PermissionRequiredMixin
from django.http import QueryDict
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views import View

from core.models import Job
from dcim.models import Site
from utilities.rqworker import any_workers_for_queue

from . import cleardata
from .models import ClearBatch

CLEAR = 'plugins:netbox_monitor:clear'
HISTORY = 'plugins:netbox_monitor:clear_history'
CONFIRM_WORD = 'CLEAR'
DONE = ('completed', 'errored', 'failed')


class _SuperuserOnly(PermissionRequiredMixin):
    permission_required = 'netbox_monitor.delete_clearbatch'

    def has_permission(self):
        return self.request.user.is_superuser and super().has_permission()


def _query(plan, **extra):
    q = QueryDict(mutable=True)
    q.setlist('cat', plan.get('cat', []))
    q['scope'] = plan.get('scope', 'all')
    q['site'] = plan.get('site') or ''
    for k, v in extra.items():
        q[k] = v
    return q.urlencode()


def _job(request, names):
    pk = request.GET.get('job')
    if not str(pk or '').isdigit():
        return None
    return Job.objects.filter(pk=pk, name__in=names).first()


def _no_worker(request):
    if not any_workers_for_queue('default'):
        messages.error(request, 'Không có netbox-worker nào đang chạy: kiểm tra `docker compose ps netbox-worker`.')
        return True
    return False


def _batches_count():
    return ClearBatch.objects.filter(status='cleared').count()


class ClearView(_SuperuserOnly, View):
    template_name = 'netbox_monitor/clear.html'

    def get(self, request):
        data = request.GET.copy()
        if data.get('all'):
            data.setlist('cat', cleardata.CAT_KEYS)
        job = _job(request, [cleardata.JOB_NAMES['preview']])
        if job and job.data and job.data.get('plan'):
            data = QueryDict(_query(job.data['plan']))
        p = cleardata.plan_from(data)
        if data.get('preview') or data.get('all'):
            if not p['cats']:
                messages.info(request, 'Chọn ít nhất một nhóm dữ liệu.')
            elif not _no_worker(request):
                job = cleardata.enqueue('preview', request, plan=cleardata.plan_to_dict(p))
                return redirect(reverse(CLEAR) + '?' + _query(cleardata.plan_to_dict(p), job=job.pk))
        counts = cleardata.category_counts(p)
        rows = [{'key': k, 'label': label, 'help': help_, 'count': counts.get(k), 'checked': k in p['cats']}
                for k, label, help_, _ in cleardata.CATEGORIES]
        result = job.data.get('result') if job and job.status == 'completed' and job.data else None
        return render(request, self.template_name, {
            'rows': rows, 'plan': p, 'result': result, 'job': job, 'job_done': job is not None and job.status in DONE,
            'sites': Site.objects.order_by('name'), 'confirm_word': CONFIRM_WORD, 'batch_count': _batches_count(),
            'tab': 'clear', 'all_checked': len(p['cats']) == len(cleardata.CAT_KEYS), 'busy': cleardata.busy(),
        })

    def post(self, request):
        p = cleardata.plan_from(request.POST)
        plan = cleardata.plan_to_dict(p)
        if not p['cats']:
            messages.info(request, 'Chọn ít nhất một nhóm dữ liệu.')
            return redirect(reverse(CLEAR))
        if (request.POST.get('confirm') or '').strip() != CONFIRM_WORD:
            messages.error(request, f'Gõ đúng chữ {CONFIRM_WORD} để xác nhận.')
            return redirect(reverse(CLEAR) + '?' + _query(plan, preview='1'))
        if cleardata.busy():
            messages.error(request, 'Đang có một lần Clear / Rollback chạy, đợi xong rồi thử lại.')
            return redirect(reverse(HISTORY))
        if _no_worker(request):
            return redirect(reverse(CLEAR))
        job = cleardata.enqueue('clear', request, plan=plan)
        return redirect(reverse(HISTORY) + f'?job={job.pk}')


class ClearHistoryView(_SuperuserOnly, View):
    template_name = 'netbox_monitor/clear.html'

    def get(self, request):
        job = _job(request, [cleardata.JOB_NAMES['clear'], cleardata.JOB_NAMES['restore']])
        batches = ClearBatch.objects.select_related('user', 'restored_by').defer('payload')
        return render(request, self.template_name, {
            'batches': batches, 'batch_count': _batches_count(), 'tab': 'history', 'job': job,
            'job_done': job is not None and job.status in DONE,
            'job_result': (job.data or {}).get('result') if job else None,
            'job_op': (job.data or {}).get('op') if job else None, 'busy': cleardata.busy(),
        })


class ClearRollbackView(_SuperuserOnly, View):
    def post(self, request, pk):
        batch = get_object_or_404(ClearBatch.objects.defer('payload'), pk=pk)
        if batch.status != 'cleared':
            messages.info(request, f'Clear #{batch.pk} đã được khôi phục rồi.')
            return redirect(reverse(HISTORY))
        if cleardata.busy():
            messages.error(request, 'Đang có một lần Clear / Rollback chạy, đợi xong rồi thử lại.')
            return redirect(reverse(HISTORY))
        if _no_worker(request):
            return redirect(reverse(HISTORY))
        job = cleardata.enqueue('restore', request, batch=batch.pk)
        return redirect(reverse(HISTORY) + f'?job={job.pk}')


class ClearDeleteView(_SuperuserOnly, View):
    """Xoá bản sao của một lần clear (không thể rollback lần đó nữa)."""
    def post(self, request, pk):
        get_object_or_404(ClearBatch.objects.defer('payload'), pk=pk).delete()
        messages.success(request, f'Đã xoá bản sao của Clear #{pk}.')
        return redirect(reverse(HISTORY))
