"""Trang "Scan & discovery": bấm nút để chạy các custom script quét / đồng bộ ngay trong menu Monitor.

Không tự viết lại logic quét: chỉ dựng form từ chính script (biến + Commit + hẹn giờ) rồi xếp job vào hàng
đợi y như trang Script gốc của NetBox. Kết quả xem ở trang Result gốc (đã bỏ tab Source, xem templates/).
Quyền: xem trang cần extras.view_script; chạy cần extras.run_script (kiểm theo từng script).
"""
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404
from django.shortcuts import redirect, render
from django.views import View

from core.models import Job
from extras.models import Script
from utilities.request import copy_safe_request
from utilities.rqworker import any_workers_for_queue

# (khoá URL, file module, class, tiêu đề, icon, mô tả ngắn hiện trên tab)
SCANS = (
    ('network', 'network_discovery.py', 'NetworkDiscovery', 'Network scan', 'mdi-radar',
     'Quét các prefix trong IPAM (ping, cổng TCP, SSH, SNMP, DNS ngược) và container Docker. '
     'IP / máy mới được tạo trong NetBox với tag "discovered". Bỏ tick Commit = chỉ xem trước, không ghi gì.'),
    ('snmp', 'discovery.py', 'SnmpDiscovery', 'Hardware sync (SNMP)', 'mdi-expansion-card',
     'Đọc SNMP của các máy đã có: tạo interface còn thiếu, cập nhật tốc độ, ghi serial number nếu trống.'),
    ('zabbix', 'zabbix_sync.py', 'ZabbixSync', 'Zabbix host sync', 'mdi-alpha-z-box',
     'Tạo / cập nhật host trên Zabbix cho Device/VM gắn tag "zabbix". Cần ZABBIX_API_TOKEN.'),
    ('health', 'health_check.py', 'HealthCheck', 'Health check now', 'mdi-heart-pulse',
     'Thu thập số liệu giám sát ngay (bình thường tự chạy mỗi phút, không cần bấm).'),
)
SCAN_KEYS = {s[0]: s for s in SCANS}


def _script(key):
    spec = SCAN_KEYS.get(key)
    if not spec:
        raise Http404
    script = Script.objects.filter(module__file_path=spec[1], name=spec[2]).select_related('module').first()
    if script is None:
        raise Http404(f'Script {spec[2]} chưa được nạp')
    return spec, script


def _form(script, data=None):
    try:
        instance = script.python_class()
    except Exception:  # module lỗi cú pháp / không nạp được
        return None, None
    # as_form trực tiếp (không back-fill default): checkbox bỏ tick phải giữ là False
    return instance, instance.as_form(data=data)


class ScanView(LoginRequiredMixin, View):
    template_name = 'netbox_monitor/scan.html'

    def _context(self, request, key, form=None, instance=None):
        if not request.user.has_perm('extras.view_script'):
            raise PermissionDenied
        spec, script = _script(key)
        if form is None:
            instance, form = _form(script)
        scripts = {s.pk: s for s in Script.objects.filter(
            module__file_path__in=[x[1] for x in SCANS], name__in=[x[2] for x in SCANS])}
        titles = {pk: next(x[3] for x in SCANS if x[2] == s.name) for pk, s in scripts.items()}
        jobs = list(Job.objects.restrict(request.user, 'view').filter(
            object_type=ContentType.objects.get_for_model(Script), object_id__in=list(scripts),
            interval__isnull=True)  # bỏ job lặp lại (HealthCheck mỗi phút) cho khỏi ngập danh sách
            .select_related('user').order_by('-created')[:15])
        for j in jobs:
            j.scan_title = titles.get(j.object_id, '?')
        return {
            'scans': SCANS, 'current': spec, 'script': script, 'script_class': instance, 'form': form,
            'can_run': request.user.has_perm('extras.run_script', obj=script) and script.is_executable,
            'jobs': jobs, 'running': any(j.status in ('pending', 'scheduled', 'running') and j.scheduled is None
                                         for j in jobs),
            'worker_ok': any_workers_for_queue('default'),
        }

    def get(self, request, key='network'):
        return render(request, self.template_name, self._context(request, key))

    def post(self, request, key='network'):
        spec, script = _script(key)
        if not request.user.has_perm('extras.run_script', obj=script):
            raise PermissionDenied
        instance, form = _form(script, request.POST)
        if form is None:
            messages.error(request, 'Không nạp được script — xem lỗi trong Customization → Scripts.')
        elif not any_workers_for_queue('default'):
            messages.error(request, 'Không chạy được: worker RQ (netbox-worker) đang không chạy.')
        elif form.is_valid():
            from extras.jobs import ScriptJob
            data = dict(form.cleaned_data)
            try:
                job = ScriptJob.enqueue(
                    instance=script, user=request.user,
                    schedule_at=data.pop('_schedule_at', None), interval=data.pop('_interval', None),
                    notifications=data.pop('_notifications', None), data=data,
                    request=copy_safe_request(request), job_timeout=script.python_class.job_timeout,
                    commit=data.pop('_commit', False),
                )
            except ValidationError as e:
                for msg in e.messages:
                    messages.error(request, f'Không chạy được: {msg}')
            else:
                messages.success(request, f'{spec[3]}: đã xếp vào hàng đợi (job #{job.pk}).')
                return redirect('extras:script_result', job_pk=job.pk)
        return render(request, self.template_name, self._context(request, key, form=form, instance=instance))
