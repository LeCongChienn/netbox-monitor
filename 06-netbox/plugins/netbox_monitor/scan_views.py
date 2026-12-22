"""Trang "Scan & discovery": bấm nút để chạy các custom script quét / đồng bộ ngay trong menu Monitor.

Không tự viết lại logic quét: chỉ dựng form từ chính script (biến + Commit + hẹn giờ) rồi xếp job vào hàng
đợi y như trang Script gốc của NetBox. Kết quả xem ở trang Result gốc (đã bỏ tab Source, xem templates/).
Quyền: xem trang cần extras.view_script; chạy cần extras.run_script (kiểm theo từng script).
"""
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views import View

from core.models import Job
from dcim.models import Site
from extras.models import Script
from utilities.request import copy_safe_request
from utilities.rqworker import any_workers_for_queue

from .models import ScanCandidate
from .scanhost import ApproveError, candidate_counts, create_host

# (khoá URL, file module, class, tiêu đề, icon, mô tả ngắn hiện trên tab)
SCANS = (
    ('network', 'network_discovery.py', 'NetworkDiscovery', 'Scan', 'mdi-radar',
     'Một lần chạy: máy đã có trong NetBox được cập nhật thông tin (SSH: OS, CPU/RAM/disk, interface, MAC, IP; '
     'SNMP: interface, tốc độ, serial). IP mới không tự tạo máy mà vào trang Review: "Ours" khi đăng nhập được bằng '
     'SSH key / SNMP v3 của mình hoặc nằm trong IP Range tag managed, còn lại "Unknown". Máy External bị bỏ qua.'),
    ('zabbix-import', 'zabbix_import.py', 'ZabbixImport', 'Zabbix import', 'mdi-database-import',
     'Nhập host từ Zabbix có sẵn (chỉ đọc): Device / VM, IP, interface, MAC, hãng / model / serial, OS, CPU / RAM / '
     'disk, hàng xóm LLDP -> cable, rồi dựng Network map theo site. Cấu hình kết nối ở Monitor → Settings → Zabbix.'),
    ('zabbix', 'zabbix_sync.py', 'ZabbixSync', 'Zabbix host sync', 'mdi-alpha-z-box',
     'Chiều ngược lại: tạo / cập nhật host trên Zabbix cho Device/VM gắn tag "zabbix" (cần token có quyền ghi).'),
    ('health', 'health_check.py', 'HealthCheck', 'Health check now', 'mdi-heart-pulse',
     'Thu thập số liệu giám sát ngay (bình thường tự chạy mỗi phút, không cần bấm).'),
)
# script cũ không còn tab riêng nhưng vẫn hiện trong "Recent runs"
LEGACY = (('discovery.py', 'SnmpDiscovery', 'Hardware sync (SNMP, old)'),)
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
        all_specs = [(x[1], x[2], x[3]) for x in SCANS] + list(LEGACY)
        scripts = {s.pk: s for s in Script.objects.filter(
            module__file_path__in=[x[0] for x in all_specs], name__in=[x[1] for x in all_specs])}
        titles = {pk: next(x[2] for x in all_specs if x[1] == s.name) for pk, s in scripts.items()}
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
            'pending': candidate_counts() if request.user.has_perm('netbox_monitor.view_scancandidate') else None,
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


# =====================================================================================================
#  Duyệt máy mới do Scan tìm thấy
# =====================================================================================================
REVIEW = 'plugins:netbox_monitor:scan_review'


class ScanReviewView(PermissionRequiredMixin, View):
    """Danh sách Ours / Unknown chờ duyệt; tab External = máy đã đánh dấu bên ngoài (bỏ đánh dấu được)."""
    permission_required = 'netbox_monitor.view_scancandidate'
    template_name = 'netbox_monitor/scan_review.html'

    def get(self, request):
        from virtualization.models import Cluster
        show = request.GET.get('show', 'pending')
        qs = ScanCandidate.objects.select_related('prefix', 'cluster', 'site', 'decided_by')
        rows = list(qs.filter(status='external' if show == 'external' else 'pending'))
        for c in rows:
            c.summary = _summary(c)
        return render(request, self.template_name, {
            'rows': rows, 'show': show, 'counts': candidate_counts(),
            'external_count': ScanCandidate.objects.filter(status='external').count(),
            'clusters': Cluster.objects.order_by('name'), 'sites': Site.objects.order_by('name'),
            'can_decide': request.user.has_perm('netbox_monitor.change_scancandidate'),
        })

    def post(self, request):
        if not request.user.has_perm('netbox_monitor.change_scancandidate'):
            raise PermissionDenied
        action = request.POST.get('action')
        pks = [x for x in request.POST.getlist('pk') if str(x).isdigit()]
        qs = ScanCandidate.objects.filter(pk__in=pks)
        if not pks or action not in ('approve', 'external', 'dismiss', 'unmark'):
            messages.info(request, 'Chọn ít nhất một máy.')
            return redirect(reverse(REVIEW))
        if action == 'external':
            n = qs.filter(status='pending').update(status='external', decided_by=request.user, decided=timezone.now())
            messages.success(request, f'Đã đánh dấu {n} máy là External: các lần Scan sau bỏ qua (theo IP và SSH host '
                                      'key), không gửi credential tới các máy này.')
        elif action == 'dismiss':
            n, _ = qs.filter(status='pending').delete()
            messages.success(request, f'Đã bỏ {n} máy khỏi danh sách (lần Scan sau sẽ xét lại).')
        elif action == 'unmark':
            n, _ = qs.filter(status='external').delete()
            messages.success(request, f'Đã bỏ đánh dấu External cho {n} máy (lần Scan sau sẽ xét lại).')
            return redirect(reverse(REVIEW) + '?show=external')
        else:
            return self.approve(request, qs.filter(status='pending'))
        return redirect(reverse(REVIEW))

    def approve(self, request, qs):
        from virtualization.models import Cluster
        need = ['ipam.add_ipaddress', 'ipam.change_ipaddress']
        kind = request.POST.get('kind') or ''
        kind = kind if kind in ('device', 'vm') else None
        cluster = Cluster.objects.filter(pk=request.POST.get('cluster') or 0).first()
        site = Site.objects.filter(pk=request.POST.get('site') or 0).first()
        monitor = bool(request.POST.get('monitor'))
        ok, failed = [], []
        log = lambda level, msg, obj=None: None  # noqa: E731
        for cand in qs:
            k = kind or cand.kind
            perms = need + (['virtualization.add_virtualmachine', 'virtualization.add_vminterface'] if k == 'vm'
                            else ['dcim.add_device', 'dcim.add_interface'])
            if not request.user.has_perms(perms):
                failed.append(f'{cand.address}: bạn chưa có quyền tạo {"VM" if k == "vm" else "Device"} / IP')
                continue
            try:
                obj = create_host(cand, kind=k, cluster=cluster if k == 'vm' else None, site=site, monitor=monitor,
                                  log=log)
            except ApproveError as exc:
                failed.append(str(exc))
                continue
            except Exception as exc:                # lỗi validate của NetBox: báo, không làm hỏng cả lượt
                failed.append(f'{cand.address}: {exc}')
                continue
            cand.delete()
            ok.append(obj)
        if ok:
            names = ', '.join(str(o) for o in ok[:10]) + (' ...' if len(ok) > 10 else '')
            messages.success(request, f'Đã tạo {len(ok)} máy: {names}.')
        for f in failed[:10]:
            messages.error(request, f)
        return redirect(reverse(REVIEW))


def _summary(c):
    from .scanhost import describe
    return describe(dict(c.info or {}, ip=c.address))
