import os
import re
from collections import Counter, OrderedDict, defaultdict
from datetime import timedelta

from django.apps import apps
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View

from dcim.models import Device, Site
from django.http import HttpResponse, JsonResponse
from virtualization.models import Cluster
from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.object_actions import AddObject, BulkDelete, BulkEdit, BulkExport, DeleteObject, EditObject, ObjectAction
from netbox.ui import actions as ui_actions, layout
from netbox.ui.panels import CommentsPanel, ObjectsTablePanel, TemplatePanel
from netbox.views import generic
from utilities.views import ViewTab, register_model_view
from virtualization.models import VirtualMachine

from . import filtersets, forms, tables, ui
from .charts import PERIODS, line_chart, series, sparkline
from .choices import SEVERITY_LEVEL, SeverityChoices
from .models import (
    Action, History, Item, Maintenance, MonitorProfile, MonitorTemplate, NetworkMap, NetworkMapRevision, Problem,
    SnmpCredential, SshCredential, SshHostKey, TagJob, Trigger, WebCheck,
)
from .targets import TARGETS, bad_values, choices, list_url, view_perm
from .utils import fmt_value, key_base, key_component, key_matches

class BulkToggle(ObjectAction):
    """Nút "Enable / Disable" cho các dòng đã chọn (model có trường enabled)."""
    name = 'bulk_toggle'
    label = 'Enable / Disable'
    multi = True
    permissions_required = {'change'}
    template_name = 'netbox_monitor/buttons/bulk_toggle.html'


CONFIG_LIST_ACTIONS = (AddObject, BulkExport, BulkDelete)
TOGGLE_LIST_ACTIONS = (AddObject, BulkExport, BulkToggle, BulkDelete)
DETAIL_ACTIONS = (EditObject, DeleteObject)


def _safe_return(request, default):
    url = request.POST.get('return_url') or request.GET.get('return_url')
    if url and url_has_allowed_host_and_scheme(url, allowed_hosts={request.get_host()}):
        return url
    return default


class _BulkToggleView(LoginRequiredMixin, View):
    """POST pk=... ?enabled=1|0 -> bật / tắt hàng loạt (có changelog, chỉ đối tượng người dùng được sửa)."""
    model = None

    def post(self, request):
        meta = self.model._meta
        if not request.user.has_perm(f'{meta.app_label}.change_{meta.model_name}'):
            raise PermissionDenied
        value = request.GET.get('enabled') == '1'
        pks = [x for x in request.POST.getlist('pk') if str(x).isdigit()]
        changed = 0
        for obj in self.model.objects.restrict(request.user, 'change').filter(pk__in=pks):
            if obj.enabled != value:
                obj.snapshot()
                obj.enabled = value
                obj.save()
                changed += 1
        if changed:
            messages.success(request, f'{"Enabled" if value else "Disabled"} {changed} {meta.verbose_name_plural}.')
        else:
            messages.info(request, 'Nothing changed (no rows selected, or already in that state).')
        return redirect(_safe_return(request, reverse(f'plugins:netbox_monitor:{meta.model_name}_list')))


def _register_toggle(model):
    view = type(f'{model.__name__}BulkToggleView', (_BulkToggleView,), {'model': model})
    register_model_view(model, 'bulk_toggle', path='toggle', detail=False)(view)
    return view


# =====================================================================================================
#  Monitor template
# =====================================================================================================
@register_model_view(MonitorTemplate, 'list', path='', detail=False)
class MonitorTemplateListView(generic.ObjectListView):
    queryset = MonitorTemplate.objects.prefetch_related('platforms', 'roles', 'match_tags', 'tags')
    table = tables.MonitorTemplateTable
    filterset = filtersets.MonitorTemplateFilterSet
    filterset_form = forms.MonitorTemplateFilterForm
    actions = CONFIG_LIST_ACTIONS


@register_model_view(MonitorTemplate)
class MonitorTemplateView(generic.ObjectView):
    queryset = MonitorTemplate.objects.all()
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.MonitorTemplatePanel(title='Template'), TagsPanel(), CommentsPanel()],
        right_panels=[ui.MonitorTemplateMatchPanel(title='Assigned hosts'), CustomFieldsPanel()],
        bottom_panels=[
            ObjectsTablePanel(
                model='netbox_monitor.Trigger', title='Trigger',
                filters={'template_id': lambda ctx: ctx['object'].pk},
                exclude_columns=['owner'],
                actions=[ui_actions.AddObject('netbox_monitor.Trigger',
                                           url_params={'template': lambda ctx: ctx['object'].pk})],
            ),
        ],
    )


@register_model_view(MonitorTemplate, 'add', detail=False)
@register_model_view(MonitorTemplate, 'edit')
class MonitorTemplateEditView(generic.ObjectEditView):
    queryset = MonitorTemplate.objects.all()
    form = forms.MonitorTemplateForm


@register_model_view(MonitorTemplate, 'delete')
class MonitorTemplateDeleteView(generic.ObjectDeleteView):
    queryset = MonitorTemplate.objects.all()


@register_model_view(MonitorTemplate, 'bulk_delete', path='delete', detail=False)
class MonitorTemplateBulkDeleteView(generic.BulkDeleteView):
    queryset = MonitorTemplate.objects.all()
    filterset = filtersets.MonitorTemplateFilterSet
    table = tables.MonitorTemplateTable


# =====================================================================================================
#  Trigger
# =====================================================================================================
@register_model_view(Trigger, 'list', path='', detail=False)
class TriggerListView(generic.ObjectListView):
    queryset = Trigger.objects.select_related('template', 'device', 'virtual_machine').prefetch_related('tags')
    table = tables.TriggerTable
    filterset = filtersets.TriggerFilterSet
    filterset_form = forms.TriggerFilterForm
    actions = (AddObject, BulkExport, BulkToggle, BulkEdit, BulkDelete)


@register_model_view(Trigger)
class TriggerView(generic.ObjectView):
    queryset = Trigger.objects.all()
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.TriggerPanel(title='Trigger'), TagsPanel(), CommentsPanel()],
        right_panels=[CustomFieldsPanel(), TemplatePanel('netbox_monitor/panels/item_keys.html')],
        bottom_panels=[
            ObjectsTablePanel(model='netbox_monitor.Problem', title='Recent problems',
                              filters={'trigger_id': lambda ctx: ctx['object'].pk}),
        ],
    )


@register_model_view(Trigger, 'add', detail=False)
@register_model_view(Trigger, 'edit')
class TriggerEditView(generic.ObjectEditView):
    queryset = Trigger.objects.all()
    form = forms.TriggerForm


@register_model_view(Trigger, 'delete')
class TriggerDeleteView(generic.ObjectDeleteView):
    queryset = Trigger.objects.all()


@register_model_view(Trigger, 'bulk_edit', path='edit', detail=False)
class TriggerBulkEditView(generic.BulkEditView):
    queryset = Trigger.objects.all()
    filterset = filtersets.TriggerFilterSet
    table = tables.TriggerTable
    form = forms.TriggerBulkEditForm


@register_model_view(Trigger, 'bulk_delete', path='delete', detail=False)
class TriggerBulkDeleteView(generic.BulkDeleteView):
    queryset = Trigger.objects.all()
    filterset = filtersets.TriggerFilterSet
    table = tables.TriggerTable


# =====================================================================================================
#  Maintenance
# =====================================================================================================
@register_model_view(Maintenance, 'list', path='', detail=False)
class MaintenanceListView(generic.ObjectListView):
    queryset = Maintenance.objects.prefetch_related('devices', 'virtual_machines', 'sites', 'clusters', 'tags')
    table = tables.MaintenanceTable
    filterset = filtersets.MaintenanceFilterSet
    filterset_form = forms.MaintenanceFilterForm
    actions = CONFIG_LIST_ACTIONS


@register_model_view(Maintenance)
class MaintenanceView(generic.ObjectView):
    queryset = Maintenance.objects.all()
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.MaintenancePanel(title='Maintenance'), TagsPanel(), CommentsPanel()],
        right_panels=[ui.MaintenanceScopePanel(title='Scope'), CustomFieldsPanel()],
    )


@register_model_view(Maintenance, 'add', detail=False)
@register_model_view(Maintenance, 'edit')
class MaintenanceEditView(generic.ObjectEditView):
    queryset = Maintenance.objects.all()
    form = forms.MaintenanceForm


@register_model_view(Maintenance, 'delete')
class MaintenanceDeleteView(generic.ObjectDeleteView):
    queryset = Maintenance.objects.all()


@register_model_view(Maintenance, 'bulk_delete', path='delete', detail=False)
class MaintenanceBulkDeleteView(generic.BulkDeleteView):
    queryset = Maintenance.objects.all()
    filterset = filtersets.MaintenanceFilterSet
    table = tables.MaintenanceTable


# =====================================================================================================
#  Action
# =====================================================================================================
@register_model_view(Action, 'list', path='', detail=False)
class ActionListView(generic.ObjectListView):
    queryset = Action.objects.select_related('contact_role').prefetch_related('tags')
    table = tables.ActionTable
    filterset = filtersets.ActionFilterSet
    filterset_form = forms.ActionFilterForm
    actions = TOGGLE_LIST_ACTIONS


class SendTestEmail(ObjectAction):
    """Nút trên trang Action: gửi email thử tới mọi người nhận của action."""
    name = 'test_email'
    label = 'Send test email'
    permissions_required = {'change'}
    url_kwargs = ['pk']
    template_name = 'netbox_monitor/buttons/test_email.html'

    @classmethod
    def get_context(cls, context, obj):
        from django.middleware.csrf import get_token
        return {'csrf': get_token(context['request'])}


def action_recipients(action):
    """Mọi người nhận email có thể có của action (không gắn với host cụ thể): email thêm + mọi contact có Contact role.
    Trả về {email: nguồn}."""
    from tenancy.models import ContactAssignment
    out = {e: 'Additional emails' for e in action.email_list}
    if action.contact_role_id:
        for a in ContactAssignment.objects.filter(role_id=action.contact_role_id).select_related('contact'):
            email = (a.contact.email or '').strip()
            if email:
                out.setdefault(email, f'Contact "{a.contact}" ({action.contact_role} on {a.object})')
    return out


@register_model_view(Action, 'test_email', path='test-email')
class ActionTestEmailView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.change_action'

    def post(self, request, pk):
        from django.conf import settings
        from django.core.mail import send_mail
        action = get_object_or_404(Action, pk=pk)
        back = redirect(action.get_absolute_url())
        if not settings.EMAIL.get('SERVER') or not settings.SERVER_EMAIL:
            messages.error(request, 'SMTP not configured: set EMAIL_SERVER / EMAIL_FROM (and credentials) in 06-netbox/.env, '
                                    'then run: docker compose up -d netbox netbox-worker')
            return back
        rcpts = action_recipients(action)
        if not rcpts:
            messages.error(request, 'No recipients: add addresses to "Additional emails", or assign contacts with an email '
                                    f'using Contact role "{action.contact_role or "—"}" to devices / VMs / sites.')
            return back
        if not action.enabled or not action.send_email:
            messages.warning(request, 'This action is disabled or "Send email" is off: the test email is sent, '
                                      'but real alerts will NOT be emailed until you enable it.')
        now = timezone.localtime()
        base = (os.environ.get('NETBOX_BASE_URL') or request.build_absolute_uri('/')).rstrip('/')
        subject = f'[NetBox monitor] TEST · Action "{action.name}"'
        ok, failed = [], []
        for email, source in rcpts.items():
            body = '\n'.join([
                'Đây là email THỬ từ NetBox monitor, không phải cảnh báo thật.',
                'This is a TEST email from NetBox monitor, not a real alert.',
                '',
                f'Time: {now:%Y-%m-%d %H:%M:%S %Z}',
                f'Action: {action.name} ({"enabled" if action.enabled else "DISABLED"})',
                f'Recipient: {email} · {source}',
                f'Minimum severity: {action.get_min_severity_display()}',
                f'Notify on recovery: {"yes" if action.notify_recovery else "no"}',
                f'Repeat interval: {action.repeat_minutes or "off"}' + (' min' if action.repeat_minutes else ''),
                f'Sent by: {request.user}',
                '',
                f'{base}{action.get_absolute_url()}',
            ])
            try:
                send_mail(subject, body, settings.SERVER_EMAIL, [email], fail_silently=False)
                ok.append(email)
            except Exception as exc:                # lỗi SMTP (sai mật khẩu, bị chặn cổng, địa chỉ bị từ chối...)
                failed.append(f'{email}: {type(exc).__name__}: {exc}')
        if ok:
            messages.success(request, f'Test email sent to {len(ok)} recipient(s): {", ".join(ok)}. '
                                      'Check inbox and spam folder.')
        for f in failed:
            messages.error(request, f'Failed: {f}')
        return back


@register_model_view(Action)
class ActionView(generic.ObjectView):
    queryset = Action.objects.all()
    template_name = 'generic/object.html'
    actions = (SendTestEmail,) + DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.ActionPanel(title='Action'), TagsPanel(), CommentsPanel()],
        right_panels=[CustomFieldsPanel()],
    )


@register_model_view(Action, 'add', detail=False)
@register_model_view(Action, 'edit')
class ActionEditView(generic.ObjectEditView):
    queryset = Action.objects.all()
    form = forms.ActionForm


@register_model_view(Action, 'delete')
class ActionDeleteView(generic.ObjectDeleteView):
    queryset = Action.objects.all()


@register_model_view(Action, 'bulk_delete', path='delete', detail=False)
class ActionBulkDeleteView(generic.BulkDeleteView):
    queryset = Action.objects.all()
    filterset = filtersets.ActionFilterSet
    table = tables.ActionTable


# =====================================================================================================
#  Problem
# =====================================================================================================
class BulkAcknowledge(ObjectAction):
    name = 'bulk_ack'
    label = 'Acknowledge'
    multi = True
    permissions_required = {'change'}
    template_name = 'netbox_monitor/buttons/bulk_ack.html'


@register_model_view(Problem, 'list', path='', detail=False)
class ProblemListView(generic.ObjectListView):
    queryset = Problem.objects.select_related('trigger', 'ack_user').prefetch_related('object', 'tags')
    table = tables.ProblemTable
    filterset = filtersets.ProblemFilterSet
    filterset_form = forms.ProblemFilterForm
    actions = (BulkExport, BulkAcknowledge, BulkDelete)
    template_name = 'netbox_monitor/problem_list.html'

    def get(self, request, *args, **kwargs):
        # Mở trang không kèm bộ lọc = xem problem đang mở (như Zabbix). Xem toàn bộ: ?status=
        # Link menu giữ dạng /problems/ không có "?" để thanh menu tô sáng đúng mục.
        if not request.GET and not request.htmx:
            return redirect(f'{request.path}?status=active')
        return super().get(request, *args, **kwargs)

    def get_extra_context(self, request):
        active = Problem.objects.filter(resolved__isnull=True)
        cnt = Counter(active.values_list('severity', flat=True))
        return {
            'severity_counts': [(v, lbl, color, cnt.get(v, 0)) for v, lbl, color in SeverityChoices.CHOICES],
            'quick_filters': [
                ('status=active', 'Active', 'mdi-alert-circle-outline'),
                ('status=active&acknowledged=false', 'Unacknowledged', 'mdi-bell-alert-outline'),
                ('status=active&severity=high&severity=disaster', 'High & Disaster', 'mdi-fire'),
                ('status=active&in_maintenance=true', 'In maintenance', 'mdi-wrench-clock'),
                ('status=active&source=zabbix', 'From Zabbix', 'mdi-alpha-z-box-outline'),
                ('status=resolved', 'Resolved', 'mdi-check-circle-outline'),
            ],
        }


@register_model_view(Problem)
class ProblemView(generic.ObjectView):
    queryset = Problem.objects.all()
    template_name = 'generic/object.html'
    actions = (DeleteObject,)
    layout = layout.SimpleLayout(
        left_panels=[ui.ProblemPanel(title='Problem'), TagsPanel()],
        right_panels=[ui.ProblemAckPanel(title='Acknowledge'),
                      TemplatePanel('netbox_monitor/panels/problem_ack.html')],
        bottom_panels=[TemplatePanel('netbox_monitor/panels/problem_graph.html')],
    )

    def get_extra_context(self, request, instance):
        item = instance.item
        ctx = {'ack_form': forms.AcknowledgeForm()}
        if item:
            # biểu đồ quanh thời điểm phát sinh: chọn khoảng vừa đủ bao problem
            age = timezone.now() - instance.started
            period = next((p for p, (d, _) in PERIODS.items() if d >= age + timedelta(minutes=30)), '90d')
            points, band = series(item, period)
            ths = [(instance.trigger.threshold, '#d63939')] if instance.trigger else []
            ctx.update(item=item, period=period,
                       chart=line_chart(points, band, item.units, period=period, thresholds=ths))
        return ctx


@register_model_view(Problem, 'delete')
class ProblemDeleteView(generic.ObjectDeleteView):
    queryset = Problem.objects.all()


@register_model_view(Problem, 'bulk_delete', path='delete', detail=False)
class ProblemBulkDeleteView(generic.BulkDeleteView):
    queryset = Problem.objects.all()
    filterset = filtersets.ProblemFilterSet
    table = tables.ProblemTable


def _acknowledge(problem, user, comment, close=False):
    problem.snapshot()
    problem.acknowledged = True
    problem.ack_user = user
    problem.ack_time = timezone.now()
    if comment:
        problem.ack_comment = (problem.ack_comment + '\n' if problem.ack_comment else '') + comment
    if close and problem.resolved is None:
        problem.resolved = timezone.now()
        problem.opdata = (problem.opdata + f' · closed manually by {user}')[:300]
    problem.save()


@register_model_view(Problem, 'ack', path='ack')
class ProblemAckView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.change_problem'

    def post(self, request, pk):
        problem = get_object_or_404(Problem.objects.restrict(request.user, 'change'), pk=pk)
        form = forms.AcknowledgeForm(request.POST)
        if form.is_valid():
            _acknowledge(problem, request.user, form.cleaned_data['comment'], form.cleaned_data['close'])
            messages.success(request, f'Acknowledged: {problem}')
            from .zabbix import acknowledge as zbx_ack
            warn = zbx_ack(problem, request.user, form.cleaned_data['comment'])
            if warn:
                messages.warning(request, warn)
        return redirect(_safe_return(request, problem.get_absolute_url()))


@register_model_view(Problem, 'bulk_ack', path='ack', detail=False)
class ProblemBulkAckView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.change_problem'

    def post(self, request):
        pks = request.POST.getlist('pk')
        n = 0
        from .zabbix import acknowledge as zbx_ack
        for problem in Problem.objects.restrict(request.user, 'change').filter(pk__in=pks, acknowledged=False):
            _acknowledge(problem, request.user, request.POST.get('comment', ''))
            zbx_ack(problem, request.user, '')
            n += 1
        messages.success(request, f'Acknowledged {n} problems')
        return redirect(_safe_return(request, '/plugins/monitor/problems/?status=active'))


# =====================================================================================================
#  Item: latest data + biểu đồ
# =====================================================================================================
def _thresholds_for(host, key):
    """Ngưỡng các trigger đang áp lên item này (để vẽ vạch trên biểu đồ)."""
    from .engine import Engine
    colors = {'info': '#4299e1', 'warning': '#f59f00', 'average': '#f76707', 'high': '#d63939', 'disaster': '#1d273b'}
    try:
        trigs = Engine().triggers_for(host) if host else []
    except Exception:
        trigs = []
    return [(t.threshold, colors.get(t.severity, '#d63939')) for t in trigs if key_matches(t.item_key, key)]


class ItemView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_item'

    def get(self, request, pk):
        item = get_object_or_404(Item, pk=pk)
        period = request.GET.get('period', '24h')
        if period not in PERIODS:
            period = '24h'
        points, band = series(item, period)
        vals = [v for _, v in points]
        stats = None
        if vals:
            stats = {'min': fmt_value(min(vals), item.units), 'avg': fmt_value(sum(vals) / len(vals), item.units),
                     'max': fmt_value(max(vals), item.units), 'last': fmt_value(item.last_value, item.units)}
        host = item.object
        recent = History.objects.filter(item=item).order_by('-clock')[:30]
        problems = Problem.objects.filter(object_type=item.object_type, object_id=item.object_id,
                                          item_key=item.key)[:20]
        return render(request, 'netbox_monitor/item.html', {
            'item': item, 'host': host, 'period': period, 'periods': list(PERIODS),
            'chart': line_chart(points, band, item.units, period=period,
                                thresholds=_thresholds_for(host, item.key)),
            'stats': stats, 'use_trend': bool(band),
            'recent': [(h.clock, fmt_value(h.value, item.units)) for h in recent],
            'problems': problems,
            'last': fmt_value(item.last_value, item.units),
        })


class LatestDataView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_item'
    LIMIT = 1000

    def get(self, request):
        q = request.GET.get('q', '').strip()
        host_q = request.GET.get('host', '').strip()
        qs = Item.objects.select_related('object_type').order_by('object_type', 'object_id', 'key')
        if q:
            qs = qs.filter(Q(key__icontains=q) | Q(name__icontains=q))
        if host_q:
            dev_ids = Device.objects.restrict(request.user, 'view').filter(
                name__icontains=host_q).values_list('pk', flat=True)
            vm_ids = VirtualMachine.objects.restrict(request.user, 'view').filter(
                name__icontains=host_q).values_list('pk', flat=True)
            qs = qs.filter(Q(object_type=ContentType.objects.get_for_model(Device), object_id__in=dev_ids)
                           | Q(object_type=ContentType.objects.get_for_model(VirtualMachine), object_id__in=vm_ids))
        total = qs.count()
        items = list(qs.prefetch_related('object')[:self.LIMIT])
        stale = timezone.now() - timedelta(minutes=5)
        groups = OrderedDict()
        for it in items:
            groups.setdefault((it.object_type_id, it.object_id), {'host': it.object, 'items': []})['items'].append({
                'item': it, 'value': fmt_value(it.last_value, it.units),
                'change': (fmt_value(it.last_value - it.prev_value, it.units)
                           if it.last_value is not None and it.prev_value is not None
                           and it.units not in ('state', 'uptime') and it.last_value != it.prev_value else ''),
                'stale': it.last_clock is None or it.last_clock < stale,
            })
        return render(request, 'netbox_monitor/latest.html', {
            'groups': groups.values(), 'q': q, 'host_q': host_q, 'total': total, 'limit': self.LIMIT,
            'quick_keys': ('available', 'cpu', 'mem', 'disk', 'if.in', 'web.up'),
        })


# =====================================================================================================
#  Tab "Monitoring" trên trang Device / VM
# =====================================================================================================
GROUPS = [
    ('Availability', ('available', 'icmp.ping', 'icmp.loss', 'icmp.rtt', 'tcp.port', 'tcp.rtt')),
    ('System', ('uptime', 'cpu', 'mem', 'docker.health', 'docker.restarts')),
    ('Storage', ('disk',)),
    ('Hardware sensors', ('temp', 'fan')),
]


def open_problem_count(obj):
    ct = ContentType.objects.get_for_model(obj)
    return Problem.objects.filter(object_type=ct, object_id=obj.pk, resolved__isnull=True).count() or None


def host_context(request, host):
    from .engine import Engine
    ct = ContentType.objects.get_for_model(host)
    items = list(Item.objects.filter(object_type=ct, object_id=host.pk).order_by('key'))
    since = timezone.now() - timedelta(hours=3)
    spark = defaultdict(list)
    for item_id, value in (History.objects.filter(item__in=items, clock__gte=since).order_by('clock')
                           .values_list('item_id', 'value')):
        spark[item_id].append(value)
    stale = timezone.now() - timedelta(minutes=5)

    def row(it):
        return {'item': it, 'value': fmt_value(it.last_value, it.units), 'spark': sparkline(spark[it.pk], it.units),
                'stale': it.last_clock is None or it.last_clock < stale}

    grouped = OrderedDict((name, []) for name, _ in GROUPS)
    ifaces = OrderedDict()
    other = []
    for it in items:
        base = key_base(it.key)
        if base.startswith('if.'):
            ifaces.setdefault(key_component(it.key), {})[base[3:]] = row(it)
            continue
        for name, bases in GROUPS:
            if base in bases:
                grouped[name].append(row(it))
                break
        else:
            other.append(row(it))
    if other:
        grouped['Other'] = other

    from .mapping import Resolver
    resolver = Resolver()
    mcfg = resolver.resolve(host)
    eng = Engine(resolver=resolver)
    problems_open = Problem.objects.filter(object_type=ct, object_id=host.pk, resolved__isnull=True)
    problems_recent = Problem.objects.filter(object_type=ct, object_id=host.pk, resolved__isnull=False)[:15]
    cf = host.custom_field_data or {}
    return {
        'groups': [(k, v) for k, v in grouped.items() if v],
        'ifaces': ifaces,
        'problems_open': sorted(problems_open, key=lambda p: -p.level),
        'problems_recent': problems_recent,
        'templates': eng.templates_for(host),
        'maintenance': eng.maintenance_for(host),
        'mon': {'status': cf.get('mon_status'), 'message': cf.get('mon_message'), 'method': cf.get('mon_method'),
                'checked': cf.get('mon_checked')},
        'monitored': mcfg.monitored,
        'mcfg': mcfg,
        'kind': 'device' if isinstance(host, Device) else 'vm',
        'problem_filter': ('device_id' if isinstance(host, Device) else 'virtual_machine_id') + f'={host.pk}',
        'trigger_filter': ('device' if isinstance(host, Device) else 'virtual_machine') + f'={host.pk}',
        'zabbix_url': _zabbix_link(host),
        'web_checks': host.monitor_web_checks.all(),
    }


def _zabbix_link(host):
    from .zabbix import ZabbixAPI, host_link
    return host_link(host) if ZabbixAPI().configured else ''  # noqa


@register_model_view(Device, 'monitoring', path='monitoring')
class DeviceMonitoringView(generic.ObjectView):
    queryset = Device.objects.all()
    template_name = 'netbox_monitor/host_monitoring.html'
    tab = ViewTab(label='Monitoring', badge=open_problem_count, weight=490, permission='netbox_monitor.view_problem')

    def get_extra_context(self, request, instance):
        return host_context(request, instance)


@register_model_view(VirtualMachine, 'monitoring', path='monitoring')
class VirtualMachineMonitoringView(generic.ObjectView):
    queryset = VirtualMachine.objects.all()
    template_name = 'netbox_monitor/host_monitoring.html'
    tab = ViewTab(label='Monitoring', badge=open_problem_count, weight=490, permission='netbox_monitor.view_problem')

    def get_extra_context(self, request, instance):
        return host_context(request, instance)


# =====================================================================================================
#  Bảng tổng quan /plugins/monitor/
# =====================================================================================================
PROBLEM_LIMIT = 100


def _healthcheck_age():
    """Số giây kể từ lần HealthCheck gần nhất (cache do script ghi) hoặc None."""
    from datetime import datetime
    from django.core.cache import cache
    last = cache.get('netbox_monitor:last_run') or {}
    try:
        return (timezone.now() - datetime.fromisoformat(last['time'])).total_seconds(), last
    except (KeyError, TypeError, ValueError):
        return None, last


def _host_kpis(user):
    """Đếm Device + VM (người dùng xem được) theo mon_status, + số problem chưa ack / đang bảo trì."""
    stat = Counter()
    for model in (Device, VirtualMachine):
        for value in model.objects.restrict(user, 'view').exclude(custom_field_data__mon_status__isnull=True).values_list(
                'custom_field_data__mon_status', flat=True):
            stat[value or 'unknown'] += 1
    monitored = stat['ok'] + stat['warning'] + stat['down']
    active = Problem.objects.filter(resolved__isnull=True)
    return {
        'monitored': monitored, 'ok': stat['ok'], 'warning': stat['warning'], 'down': stat['down'],
        'unmonitored': stat['unknown'],
        'up_pct': round(100 * (stat['ok'] + stat['warning']) / monitored, 1) if monitored else None,
        'unacked': active.filter(acknowledged=False).count(),
        'in_maintenance': active.filter(in_maintenance=True).count(),
    }


class OverviewView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_problem'

    def get(self, request):
        summary, problems = [], []
        for t in TARGETS:
            if not request.user.has_perm(view_perm(t)):
                continue
            model = apps.get_model(t['model'])
            field = f"custom_field_data__{t['field']}"
            qs = model.objects.exclude(**{f'{field}__isnull': True})
            if t['field'] == 'mon_status':
                qs = qs.exclude(**{field: 'unknown'})              # bỏ mục "Not monitored" khỏi từng phần
            counts = []
            for value, label, color in choices(t):
                if t['field'] == 'mon_status' and value == 'unknown':
                    continue
                counts.append(dict(label=label, color=color, url=list_url(t, value),
                                   count=qs.filter(**{field: value}).count()))
            summary.append(dict(target=t, total=qs.count(), url=list_url(t), counts=counts))

            bad = qs.filter(**{f'{field}__in': bad_values(t)})
            n_bad = bad.count()
            if n_bad and t['key'] not in ('device', 'vm'):          # Device/VM đã có ở bảng Problem
                label_of = {v: lbl for v, lbl, _ in choices(t)}
                color_of = {v: c for v, _, c in choices(t)}
                rows = []
                for obj in bad[:PROBLEM_LIMIT]:
                    cf = obj.custom_field_data or {}
                    value = cf.get(t['field'])
                    rows.append(dict(obj=obj, parent=getattr(obj, 'device', None) or getattr(obj, 'virtual_machine', None),
                                     status=label_of.get(value, value), color=color_of.get(value, 'secondary'),
                                     message=cf.get('mon_message') or '', checked=cf.get('mon_checked') or ''))
                problems.append(dict(target=t, rows=rows, total=n_bad, url=list_url(t, problems=True)))

        active = Problem.objects.filter(resolved__isnull=True).prefetch_related('object')
        cnt = Counter(active.values_list('severity', flat=True))
        active_list = sorted(active, key=lambda p: (-p.level, p.started))[:30]
        # top CPU / RAM
        top = {}
        for key, label in (('cpu', 'CPU'), ('mem', 'RAM')):
            top[label] = [(it.object, fmt_value(it.last_value, '%'), it) for it in
                          Item.objects.filter(key=key, last_value__isnull=False,
                                              last_clock__gte=timezone.now() - timedelta(minutes=5))
                          .prefetch_related('object').order_by('-last_value')[:5]]
        maint = Maintenance.objects.filter(start__lte=timezone.now(), end__gte=timezone.now())
        hc_age, hc_last = _healthcheck_age()
        return render(request, 'netbox_monitor/overview.html', {
            'kpi': _host_kpis(request.user), 'hc_age': hc_age, 'hc_last': hc_last,
            'summary': summary,
            'problems': problems,
            'severity_counts': [(v, lbl, color, cnt.get(v, 0)) for v, lbl, color in SeverityChoices.CHOICES],
            'active_problems': active_list,
            'active_total': sum(cnt.values()),
            'top': top,
            'maintenances': maint,
        })


# =====================================================================================================
#  Web check
# =====================================================================================================
@register_model_view(WebCheck, 'list', path='', detail=False)
class WebCheckListView(generic.ObjectListView):
    queryset = WebCheck.objects.select_related('device', 'virtual_machine').prefetch_related('tags')
    table = tables.WebCheckTable
    filterset = filtersets.WebCheckFilterSet
    filterset_form = forms.WebCheckFilterForm
    actions = TOGGLE_LIST_ACTIONS


@register_model_view(WebCheck)
class WebCheckView(generic.ObjectView):
    queryset = WebCheck.objects.all()
    template_name = 'netbox_monitor/webcheck.html'
    actions = DETAIL_ACTIONS

    def get_extra_context(self, request, instance):
        ct = ContentType.objects.get_for_model(WebCheck)
        items = {i.key: i for i in Item.objects.filter(object_type=ct, object_id=instance.pk)}
        period = request.GET.get('period', '24h') if request.GET.get('period') in PERIODS else '24h'
        chart = None
        if 'web.time' in items:
            pts, band = series(items['web.time'], period)
            chart = line_chart(pts, band, 'ms', period=period, thresholds=_thresholds_for(instance, 'web.time'))
        return {
            'items': [(i, fmt_value(i.last_value, i.units)) for i in items.values()],
            'chart': chart, 'period': period, 'periods': list(PERIODS),
            'problems_open': Problem.objects.filter(object_type=ct, object_id=instance.pk, resolved__isnull=True),
            'problems_recent': Problem.objects.filter(object_type=ct, object_id=instance.pk,
                                                      resolved__isnull=False)[:15],
        }


@register_model_view(WebCheck, 'add', detail=False)
@register_model_view(WebCheck, 'edit')
class WebCheckEditView(generic.ObjectEditView):
    queryset = WebCheck.objects.all()
    form = forms.WebCheckForm


@register_model_view(WebCheck, 'delete')
class WebCheckDeleteView(generic.ObjectDeleteView):
    queryset = WebCheck.objects.all()


@register_model_view(WebCheck, 'bulk_delete', path='delete', detail=False)
class WebCheckBulkDeleteView(generic.BulkDeleteView):
    queryset = WebCheck.objects.all()
    filterset = filtersets.WebCheckFilterSet
    table = tables.WebCheckTable


# =====================================================================================================
#  Báo cáo SLA
# =====================================================================================================
class SlaView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_item'

    def get(self, request):
        from .reports import sla_report
        try:
            days = max(1, min(90, int(request.GET.get('days', 30))))
            target = float(request.GET.get('target', 99.9))
        except ValueError:
            days, target = 30, 99.9
        site_id = request.GET.get('site') or None
        rep = sla_report(days, site_id=site_id, target=target)
        if request.GET.get('export') == 'csv':
            import csv
            resp = HttpResponse(content_type='text/csv; charset=utf-8')
            resp['Content-Disposition'] = f'attachment; filename="sla_{days}d.csv"'
            resp.write('\ufeff')
            w = csv.writer(resp)
            w.writerow(['Host', 'Type', 'Site', 'Availability %', 'Target met', 'Downtime (min)', 'Problems',
                        'Problem hours', 'MTTR (min)', 'Data coverage %'])
            for r in rep['rows']:
                w.writerow([r['host'], r['kind'], r['site'] or '', f"{r['availability']:.4f}", 'Yes' if r['ok'] else 'No',
                            r['down_minutes'], r['problems'], f"{r['problem_hours']:.2f}",
                            f"{r['mttr_minutes']:.1f}" if r['mttr_minutes'] is not None else '',
                            f"{r['coverage']:.1f}"])
            return resp
        return render(request, 'netbox_monitor/sla.html', {
            'rep': rep, 'sites': Site.objects.all(), 'site_id': int(site_id) if site_id else None,
            'day_choices': (1, 7, 30, 90),
        })


# =====================================================================================================
#  Bản đồ mạng
# =====================================================================================================
# Bản đồ trả về toàn bộ Device/VM/cable -> chỉ người được xem cả Device lẫn VM
MAP_PERMS = ('dcim.view_device', 'virtualization.view_virtualmachine', 'dcim.view_cable')


class MapView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = MAP_PERMS

    def get(self, request):
        return render(request, 'netbox_monitor/map.html', {
            'sites': Site.objects.restrict(request.user, 'view'), 'site_id': request.GET.get('site', ''),
            'all': request.GET.get('all', ''),
        })


class MapDataView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = MAP_PERMS

    def get(self, request):
        from .reports import topology
        data = topology(request.GET.get('site') or None, bool(request.GET.get('all')))
        pk = request.GET.get('map')
        if pk and pk.isdigit():
            # toạ độ lấy từ sơ đồ gốc (draw.io, Visio...) -> bản đồ giữ đúng bố cục người vẽ
            netmap = NetworkMap.objects.restrict(request.user, 'view').filter(pk=pk).first()
            data['layout'] = (netmap.layout or {}) if netmap else {}
        return JsonResponse(data)


# =====================================================================================================
#  Tab "Monitoring" trên Cluster: tổng hợp host bên trong (Site / Location / Rack không có tab riêng)
# =====================================================================================================
def hosts_in(obj):
    devs = Device.objects.none()
    vms = VirtualMachine.objects.none()
    if isinstance(obj, Cluster):
        devs = Device.objects.filter(cluster=obj)
        vms = VirtualMachine.objects.filter(cluster=obj)
    return list(devs.distinct().prefetch_related('tags')), list(vms.distinct().prefetch_related('tags'))


def _host_problem_q(devs, vms):
    q = Q(pk__in=[])
    if devs:
        q |= Q(object_type=ContentType.objects.get_for_model(Device), object_id__in=[d.pk for d in devs])
    if vms:
        q |= Q(object_type=ContentType.objects.get_for_model(VirtualMachine), object_id__in=[v.pk for v in vms])
    return q


def group_problem_count(obj):
    devs, vms = hosts_in(obj)
    return Problem.objects.filter(_host_problem_q(devs, vms), resolved__isnull=True).count() or None


def group_context(obj):
    devs, vms = hosts_in(obj)
    q = _host_problem_q(devs, vms)
    from .mapping import Resolver
    resolver = Resolver()                      # cùng quy tắc với HealthCheck (tag job / hồ sơ / no-monitor)
    rows = []
    for h in devs + vms:
        cf = h.custom_field_data or {}
        mcfg = resolver.resolve(h)
        rows.append({'host': h, 'kind': 'Device' if isinstance(h, Device) else 'VM',
                     'monitored': mcfg.monitored, 'reason': '' if mcfg.monitored else mcfg.reason,
                     'status': cf.get('mon_status') or 'unknown', 'message': cf.get('mon_message') or '',
                     'cpu': cf.get('mon_cpu'), 'mem': cf.get('mon_mem'), 'uptime': cf.get('mon_uptime')})
    order = {'down': 0, 'warning': 1, 'unknown': 3, 'ok': 2}
    rows.sort(key=lambda r: (not r['monitored'], order.get(r['status'], 4), str(r['host'])))
    cnt = Counter(r['status'] for r in rows if r['monitored'])
    site_id = obj.pk if isinstance(obj, Site) else getattr(getattr(obj, 'site', None), 'pk', None) or \
        getattr(getattr(obj, '_site', None), 'pk', None)
    return {
        'rows': rows, 'counts': [(k, cnt.get(k, 0)) for k in ('ok', 'warning', 'down')],
        'unmonitored': sum(1 for r in rows if not r['monitored']),
        'problems_open': sorted(Problem.objects.filter(q, resolved__isnull=True).prefetch_related('object'),
                                key=lambda p: (-p.level, p.started)),
        'problems_recent': Problem.objects.filter(q, resolved__isnull=False).prefetch_related('object')[:15],
        'site_id': site_id,
    }


def _group_view(model, weight=1200):
    @register_model_view(model, 'monitoring', path='monitoring')
    class GroupMonitoringView(generic.ObjectView):
        queryset = model.objects.all()
        template_name = 'netbox_monitor/group_monitoring.html'
        tab = ViewTab(label='Monitoring', badge=group_problem_count, weight=weight,
                      permission='netbox_monitor.view_problem')

        def get_extra_context(self, request, instance):
            return group_context(instance)

    GroupMonitoringView.__name__ = f'{model.__name__}MonitoringView'
    return GroupMonitoringView


ClusterMonitoringView = _group_view(Cluster)

# =====================================================================================================
#  SNMP credential
# =====================================================================================================
@register_model_view(SnmpCredential, 'list', path='', detail=False)
class SnmpCredentialListView(generic.ObjectListView):
    queryset = SnmpCredential.objects.prefetch_related('tags')
    table = tables.SnmpCredentialTable
    filterset = filtersets.SnmpCredentialFilterSet
    filterset_form = forms.SnmpCredentialFilterForm
    actions = CONFIG_LIST_ACTIONS


@register_model_view(SnmpCredential)
class SnmpCredentialView(generic.ObjectView):
    queryset = SnmpCredential.objects.all()
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.SnmpCredentialPanel(title='SNMP credential'), TagsPanel(), CommentsPanel()],
        right_panels=[CustomFieldsPanel()],
        bottom_panels=[ObjectsTablePanel(model='netbox_monitor.MonitorProfile', title='Profiles using this credential',
                                         filters={'credential_id': lambda ctx: ctx['object'].pk})],
    )


@register_model_view(SnmpCredential, 'add', detail=False)
@register_model_view(SnmpCredential, 'edit')
class SnmpCredentialEditView(generic.ObjectEditView):
    queryset = SnmpCredential.objects.all()
    form = forms.SnmpCredentialForm


@register_model_view(SnmpCredential, 'delete')
class SnmpCredentialDeleteView(generic.ObjectDeleteView):
    queryset = SnmpCredential.objects.all()


@register_model_view(SnmpCredential, 'bulk_delete', path='delete', detail=False)
class SnmpCredentialBulkDeleteView(generic.BulkDeleteView):
    queryset = SnmpCredential.objects.all()
    filterset = filtersets.SnmpCredentialFilterSet
    table = tables.SnmpCredentialTable


# =====================================================================================================
#  SSH credential / SSH host key
# =====================================================================================================
@register_model_view(SshCredential, 'list', path='', detail=False)
class SshCredentialListView(generic.ObjectListView):
    queryset = SshCredential.objects.prefetch_related('tags')
    table = tables.SshCredentialTable
    filterset = filtersets.SshCredentialFilterSet
    filterset_form = forms.SshCredentialFilterForm
    actions = CONFIG_LIST_ACTIONS


@register_model_view(SshCredential)
class SshCredentialView(generic.ObjectView):
    queryset = SshCredential.objects.all()
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.SshCredentialPanel(title='SSH credential'), CommentsPanel()],
        right_panels=[TemplatePanel('netbox_monitor/panels/ssh_help.html'), TagsPanel(), CustomFieldsPanel()],
        bottom_panels=[
            ObjectsTablePanel(model='netbox_monitor.TagJob', title='Tag jobs using this credential',
                              filters={'ssh_credential_id': lambda ctx: ctx['object'].pk}),
            ObjectsTablePanel(model='netbox_monitor.MonitorProfile', title='Profiles using this credential',
                              filters={'ssh_credential_id': lambda ctx: ctx['object'].pk}),
        ],
    )

    def get_extra_context(self, request, instance):
        from .sshprobe import KEY_DIR
        pub, err = None, None
        if instance.auth_type == 'key_file' and instance.key_file:
            try:                                           # chỉ đọc file .pub (khoá công khai), không bao giờ khoá bí mật
                with open(os.path.join(KEY_DIR, instance.key_file + '.pub'), encoding='utf-8') as fh:
                    pub = fh.read().strip()[:2000]
            except OSError as exc:
                err = exc.strerror
        return {'public_key': pub, 'public_key_error': err, 'key_dir': KEY_DIR}


@register_model_view(SshCredential, 'add', detail=False)
@register_model_view(SshCredential, 'edit')
class SshCredentialEditView(generic.ObjectEditView):
    queryset = SshCredential.objects.all()
    form = forms.SshCredentialForm


@register_model_view(SshCredential, 'delete')
class SshCredentialDeleteView(generic.ObjectDeleteView):
    queryset = SshCredential.objects.all()


@register_model_view(SshCredential, 'bulk_delete', path='delete', detail=False)
class SshCredentialBulkDeleteView(generic.BulkDeleteView):
    queryset = SshCredential.objects.all()
    filterset = filtersets.SshCredentialFilterSet
    table = tables.SshCredentialTable


@register_model_view(SshHostKey, 'list', path='', detail=False)
class SshHostKeyListView(generic.ObjectListView):
    queryset = SshHostKey.objects.prefetch_related('tags')
    table = tables.SshHostKeyTable
    filterset = filtersets.SshHostKeyFilterSet
    filterset_form = forms.SshHostKeyFilterForm
    actions = CONFIG_LIST_ACTIONS


@register_model_view(SshHostKey)
class SshHostKeyView(generic.ObjectView):
    queryset = SshHostKey.objects.all()
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.SshHostKeyPanel(title='SSH host key'), CommentsPanel()],
        right_panels=[TagsPanel(), CustomFieldsPanel()],
    )


@register_model_view(SshHostKey, 'add', detail=False)
@register_model_view(SshHostKey, 'edit')
class SshHostKeyEditView(generic.ObjectEditView):
    queryset = SshHostKey.objects.all()
    form = forms.SshHostKeyForm


@register_model_view(SshHostKey, 'delete')
class SshHostKeyDeleteView(generic.ObjectDeleteView):
    queryset = SshHostKey.objects.all()


@register_model_view(SshHostKey, 'bulk_delete', path='delete', detail=False)
class SshHostKeyBulkDeleteView(generic.BulkDeleteView):
    queryset = SshHostKey.objects.all()
    filterset = filtersets.SshHostKeyFilterSet
    table = tables.SshHostKeyTable


# =====================================================================================================
#  Tag job: gắn tag vào Device / VM là tự chạy việc
# =====================================================================================================
@register_model_view(TagJob, 'list', path='', detail=False)
class TagJobListView(generic.ObjectListView):
    queryset = TagJob.objects.select_related('tag', 'ssh_credential', 'snmp_credential').prefetch_related(
        'templates', 'tags')
    table = tables.TagJobTable
    filterset = filtersets.TagJobFilterSet
    filterset_form = forms.TagJobFilterForm
    actions = TOGGLE_LIST_ACTIONS
    template_name = 'netbox_monitor/tagjob_list.html'

    def get_extra_context(self, request):
        qs = TagJob.objects.restrict(request.user, 'view')
        stats = {r['job_type']: r for r in qs.values('job_type').annotate(
            n=Count('id'), on=Count('id', filter=Q(enabled=True)))}
        return {'job_types': [
            dict(value=v, label=lbl, count=stats.get(v, {}).get('n', 0), enabled=stats.get(v, {}).get('on', 0),
                 **{k: TagJob.JOB_INFO[v][k] for k in ('color', 'icon', 'summary')})
            for v, lbl in TagJob.JOB_TYPES]}


@register_model_view(TagJob)
class TagJobView(generic.ObjectView):
    queryset = TagJob.objects.select_related('tag')
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        # chỉ hiện panel cấu hình của đúng loại job
        left_panels=[ui.TagJobPanel(title='Tag job'), ui.TagJobMonitorPanel(title='Monitor settings'),
                     ui.TagJobInventoryPanel(title='Inventory settings'),
                     ui.TagJobMaintenancePanel(title='Maintenance settings'), CommentsPanel()],
        right_panels=[TemplatePanel('netbox_monitor/panels/tagjob_help.html'), TagsPanel(), CustomFieldsPanel()],
        bottom_panels=[
            ObjectsTablePanel(model='dcim.Device', title='Devices with this tag',
                              filters={'tag': lambda ctx: ctx['object'].tag.slug}),
            ObjectsTablePanel(model='virtualization.VirtualMachine', title='Virtual machines with this tag',
                              filters={'tag': lambda ctx: ctx['object'].tag.slug}),
        ],
    )


@register_model_view(TagJob, 'add', detail=False)
@register_model_view(TagJob, 'edit')
class TagJobEditView(generic.ObjectEditView):
    queryset = TagJob.objects.all()
    form = forms.TagJobForm
    template_name = 'netbox_monitor/tagjob_edit.html'


@register_model_view(TagJob, 'delete')
class TagJobDeleteView(generic.ObjectDeleteView):
    queryset = TagJob.objects.all()


@register_model_view(TagJob, 'bulk_delete', path='delete', detail=False)
class TagJobBulkDeleteView(generic.BulkDeleteView):
    queryset = TagJob.objects.all()
    filterset = filtersets.TagJobFilterSet
    table = tables.TagJobTable


# =====================================================================================================
#  Hồ sơ giám sát (ánh xạ đối tượng NetBox -> cách giám sát)
# =====================================================================================================
@register_model_view(MonitorProfile, 'list', path='', detail=False)
class MonitorProfileListView(generic.ObjectListView):
    queryset = MonitorProfile.objects.select_related('credential').prefetch_related(
        'sites', 'roles', 'platforms', 'match_tags', 'templates', 'tags')
    table = tables.MonitorProfileTable
    filterset = filtersets.MonitorProfileFilterSet
    filterset_form = forms.MonitorProfileFilterForm
    actions = TOGGLE_LIST_ACTIONS
    template_name = 'netbox_monitor/profile_list.html'


@register_model_view(MonitorProfile)
class MonitorProfileView(generic.ObjectView):
    queryset = MonitorProfile.objects.all()
    template_name = 'generic/object.html'
    actions = DETAIL_ACTIONS
    layout = layout.SimpleLayout(
        left_panels=[ui.MonitorProfilePanel(title='Monitoring profile'), TagsPanel(), CommentsPanel()],
        right_panels=[ui.MonitorProfileMatchPanel(title='Match criteria'), CustomFieldsPanel()],
        bottom_panels=[TemplatePanel('netbox_monitor/panels/profile_matches.html')],
    )

    def get_extra_context(self, request, instance):
        from .mapping import Resolver
        res = Resolver()
        rows = [c for c in res.all_configs() if c.profile is not None and c.profile.pk == instance.pk]
        shadowed = None
        if not instance.enabled:
            shadowed = 'Profile is disabled: it applies to no objects.'
        return {'matches': rows[:500], 'match_total': len(rows),
                'match_monitored': sum(1 for c in rows if c.monitored), 'shadowed': shadowed}


@register_model_view(MonitorProfile, 'add', detail=False)
@register_model_view(MonitorProfile, 'edit')
class MonitorProfileEditView(generic.ObjectEditView):
    queryset = MonitorProfile.objects.all()
    form = forms.MonitorProfileForm


@register_model_view(MonitorProfile, 'delete')
class MonitorProfileDeleteView(generic.ObjectDeleteView):
    queryset = MonitorProfile.objects.all()


@register_model_view(MonitorProfile, 'bulk_delete', path='delete', detail=False)
class MonitorProfileBulkDeleteView(generic.BulkDeleteView):
    queryset = MonitorProfile.objects.all()
    filterset = filtersets.MonitorProfileFilterSet
    table = tables.MonitorProfileTable


# =====================================================================================================
#  Phủ giám sát: mọi Device/VM, đang được giám sát hay chưa, vì sao, theo cấu hình nào
# =====================================================================================================
STATE_LABEL = {
    'monitored': ('Monitored', 'green'),
    'not_enrolled': ('Not enrolled', 'secondary'),
    'no_address': ('No address', 'orange'),
    'inactive': ('Inactive', 'secondary'),
    'excluded': ('Excluded', 'dark'),
}


class CoverageView(LoginRequiredMixin, View):
    LIMIT = 1000

    def _configs(self, request):
        from .mapping import Resolver
        res = Resolver()
        configs = res.all_configs()
        g = request.GET
        q = (g.get('q') or '').strip().lower()
        out = []
        for c in configs:
            o = c.obj
            if q and q not in o.name.lower() and q not in c.address.lower():
                continue
            if g.get('site') and str(o.site_id) != g['site']:
                continue
            if g.get('kind') and c.kind != g['kind']:
                continue
            if g.get('state') and c.state != g['state']:
                continue
            if g.get('method') and (not c.monitored or c.method != g['method']):
                continue
            if g.get('profile') and str(getattr(c.profile, 'pk', '')) != g['profile']:
                continue
            out.append(c)
        return configs, out, res

    def get(self, request):
        if not (request.user.has_perm('dcim.view_device') or request.user.has_perm('virtualization.view_virtualmachine')):
            return redirect('plugins:netbox_monitor:overview')
        configs, rows, res = self._configs(request)
        cnt = Counter(c.state for c in configs)
        methods = Counter(c.method for c in configs if c.monitored)
        for c in rows:
            c.state_label, c.state_color = STATE_LABEL.get(c.state, (c.state, 'secondary'))
        return render(request, 'netbox_monitor/coverage.html', {
            'rows': rows[:self.LIMIT], 'shown': len(rows), 'limit': self.LIMIT, 'total': len(configs),
            'counts': [(k, STATE_LABEL[k][0], STATE_LABEL[k][1], cnt.get(k, 0)) for k in STATE_LABEL],
            'methods': [(dict(MonitorProfile.METHODS).get(m, m), n) for m, n in methods.most_common()],
            'pct': round(cnt.get('monitored', 0) * 100 / len(configs)) if configs else 0,
            'sites': Site.objects.all(), 'profiles': res.profiles, 'bulk_form': forms.CoverageBulkForm(),
            'states': [(k, v[0]) for k, v in STATE_LABEL.items()], 'method_choices': MonitorProfile.METHODS,
            'g': request.GET, 'has_profiles': bool(res.profiles),
        })

    def post(self, request):
        from extras.models import Tag
        from .mapping import TAG_EXCLUDE, TAG_MONITOR, TAG_ZABBIX
        form = forms.CoverageBulkForm(request.POST)
        back = _safe_return(request, request.path)
        if not form.is_valid():
            messages.error(request, 'Invalid action')
            return redirect(back)
        action, method = form.cleaned_data['action'], form.cleaned_data['method']
        if action in ('job_add', 'job_remove'):
            tag, add = form.cleaned_data['tag_job'].tag, action == 'job_add'
        else:
            slug, add = {'enable': (TAG_MONITOR, True), 'disable': (TAG_MONITOR, False),
                         'exclude': (TAG_EXCLUDE, True), 'include': (TAG_EXCLUDE, False),
                         'zabbix': (TAG_ZABBIX, True), 'unzabbix': (TAG_ZABBIX, False)}[action]
            tag, _ = Tag.objects.get_or_create(slug=slug, defaults={'name': slug})
        done = denied = 0
        for model, field in ((Device, 'dev'), (VirtualMachine, 'vm')):
            pks = [int(x) for x in request.POST.getlist(f'pk_{field}') if x.isdigit()]
            if not pks:
                continue
            allowed = model.objects.restrict(request.user, 'change').filter(pk__in=pks)
            denied += len(pks) - allowed.count()
            for obj in allowed:
                obj.snapshot()
                if method and action == 'enable':
                    obj.custom_field_data['mon_method'] = method
                    obj.save()
                (obj.tags.add if add else obj.tags.remove)(tag)
                done += 1
        if done:
            what = f'tag {tag} {"added" if add else "removed"}' if action.startswith('job_') else dict(form.ACTIONS)[action]
            messages.success(request, f'Updated {done} objects ({what}). '
                                      'Takes effect on the next HealthCheck run (≤ 1 min).')
        if denied:
            messages.warning(request, f'{denied} objects skipped (no change permission)')
        if not done and not denied:
            messages.warning(request, 'No objects selected')
        return redirect(back)


# =====================================================================================================
#  Thử kết nối: chạy đúng cách HealthCheck sẽ giám sát một host
# =====================================================================================================
class HostTestView(LoginRequiredMixin, View):
    def get(self, request, kind, pk):
        from .mapping import Resolver
        from .probe import test_host
        model = Device if kind == 'device' else VirtualMachine
        obj = get_object_or_404(model.objects.restrict(request.user, 'view'), pk=pk)
        cfg = Resolver().resolve(obj)
        if cfg.uses_ssh and not request.user.has_perm('netbox_monitor.view_sshcredential'):
            # đăng nhập SSH bằng credential dùng chung -> chỉ người được xem SSH credential mới được bấm thử
            cfg.ssh, cfg.reason = None, 'You need permission "view SSH credential" to run an SSH test'
        steps = test_host(cfg) if request.GET.get('run', '1') == '1' else []
        snmp = None
        if cfg.uses_snmp and cfg.snmp:
            s = cfg.snmp
            snmp = (f"v3 · user {s.get('user')} · {s.get('level')}" if str(s.get('version')) == '3'
                    else 'v2c · community ' + ('••••' if s.get('community') else '(empty)')) + \
                f" · UDP {s.get('port', 161)} · {s.get('name', '')}"
        ok = all(st[1] is not False for st in steps) if steps else None
        return render(request, 'netbox_monitor/host_test.html', {
            'object': obj, 'cfg': cfg, 'steps': steps, 'snmp': snmp, 'ok': ok,
            'return_url': _safe_return(request, obj.get_absolute_url() + 'monitoring/'),
        })


# =====================================================================================================
#  Trạng thái hệ thống giám sát (self-monitoring)
# =====================================================================================================
class SystemView(LoginRequiredMixin, PermissionRequiredMixin, View):
    # Lộ thông tin hệ thống (worker, dung lượng bảng, tích hợp) -> chỉ người xem được job hệ thống
    permission_required = 'core.view_job'

    def get(self, request):
        import os
        from datetime import datetime
        from django.conf import settings
        from django.core.cache import cache
        from django.db import connection
        from core.models import Job
        from extras.models import Script as ScriptModel
        from netbox.plugins import get_plugin_config

        now = timezone.now()
        last = cache.get('netbox_monitor:last_run') or {}
        age = None
        if last.get('time'):
            age = (now - datetime.fromisoformat(last['time'])).total_seconds()

        scripts = []
        for s in ScriptModel.objects.filter(module__file_path__in=['health_check.py', 'discovery.py',
                                                                   'zabbix_sync.py']).select_related('module'):
            jobs = Job.objects.filter(object_type=ContentType.objects.get_for_model(ScriptModel), object_id=s.pk)
            scheduled = jobs.filter(status__in=['scheduled', 'pending']).order_by('scheduled').first()
            done = jobs.exclude(status__in=['scheduled', 'pending', 'running']).order_by('-created').first()
            scripts.append({'script': s, 'scheduled': scheduled, 'last': done,
                            'interval': getattr(scheduled, 'interval', None)})

        workers = []
        try:
            import django_rq
            from rq import Worker
            q = django_rq.get_queue('default')
            workers = [(w.name[:12], w.get_state(), w.last_heartbeat) for w in Worker.all(connection=q.connection)]
            queued = {name: django_rq.get_queue(name).count for name in ('high', 'default', 'low')}
        except Exception as exc:
            queued = {'error': str(exc)}

        sizes = {}
        with connection.cursor() as c:
            c.execute("""select c.relname, c.reltuples::bigint, pg_total_relation_size(c.oid)
                         from pg_class c where c.relname in ('netbox_monitor_history', 'netbox_monitor_trend',
                         'netbox_monitor_item', 'netbox_monitor_problem')""")
            for name, rows, size in c.fetchall():
                sizes[name.replace('netbox_monitor_', '')] = (max(rows, 0), size)
        stale_cut = now - timedelta(minutes=5)
        ct_ids = [ContentType.objects.get_for_model(m).pk for m in (Device, VirtualMachine)]
        stale = Item.objects.filter(object_type_id__in=ct_ids, key='available', last_clock__lt=stale_cut).count()

        email = getattr(settings, 'EMAIL', {}) or {}
        from .zabbix import config as zbx_config, test_connection
        zcfg = zbx_config()
        zbx = {'configured': zcfg['enabled'], 'version': None, 'error': None}
        if zcfg['enabled']:
            from .zabbix import ZabbixAPI
            t = test_connection(ZabbixAPI(timeout=3))
            zbx['version'], zbx['error'] = t['version'] or None, (t['error'] or None) if not t['ok'] else None
        integrations = [
            ('Email (SMTP)', bool(email.get('SERVER') and email.get('FROM_EMAIL')),
             f"{email.get('SERVER') or '—'}:{email.get('PORT') or ''}"),
            ('Telegram', bool(os.environ.get('TELEGRAM_BOT_TOKEN')),
             'TELEGRAM_BOT_TOKEN set' if os.environ.get('TELEGRAM_BOT_TOKEN') else 'TELEGRAM_BOT_TOKEN not set'),
            ('Zabbix API', bool(zbx['version']) and zbx['configured'] and not zbx['error'],
             (f"Zabbix {zbx['version']}" if zbx['version'] else '') +
             ('' if zbx['configured'] else 'Not configured (optional) · Monitor → Settings → Zabbix') +
             (f" · {zbx['error']}" if zbx['error'] else '')),
            ('Webhook', Action.objects.filter(enabled=True).exclude(webhook_url='').exists(),
             f"{Action.objects.filter(enabled=True).exclude(webhook_url='').count()} actions with webhook"),
        ]
        return render(request, 'netbox_monitor/system.html', {
            'last': last, 'age': age, 'scripts': scripts, 'workers': workers, 'queued': queued, 'sizes': sizes,
            'stale': stale, 'integrations': integrations,
            'retention': [('History (raw)', get_plugin_config('netbox_monitor', 'history_days'), 'days'),
                          ('Trends (hourly)', get_plugin_config('netbox_monitor', 'trend_days'), 'days'),
                          ('Resolved problems', get_plugin_config('netbox_monitor', 'problem_days'), 'days')],
            'open_problems': Problem.objects.filter(resolved__isnull=True).count(),
            'profiles': MonitorProfile.objects.filter(enabled=True).count(),
            'credentials': SnmpCredential.objects.count(),
        })


# =====================================================================================================
#  Network map: nhập sơ đồ từ file -> Device / Interface / Cable của một Site; Update; Rollback
# =====================================================================================================
MAP_IMPORT_PERMS = ('netbox_monitor.add_networkmap', 'dcim.add_site', 'dcim.add_device', 'dcim.add_interface',
                    'dcim.add_cable')
MAP_CHANGE_PERMS = ('netbox_monitor.change_networkmap', 'dcim.add_device', 'dcim.add_interface', 'dcim.add_cable',
                    'dcim.change_device', 'dcim.delete_device', 'dcim.delete_interface', 'dcim.delete_cable')


class ImportMapButton(ObjectAction):
    name = 'add'
    label = 'Import from file'
    permissions_required = {'add'}
    template_name = 'netbox_monitor/buttons/map_import.html'


class BuildMapButton(ObjectAction):
    name = 'build'
    label = 'Build from NetBox data'
    permissions_required = {'add'}
    template_name = 'netbox_monitor/buttons/map_build.html'

    @classmethod
    def get_url(cls, obj):
        return reverse('plugins:netbox_monitor:networkmap_build')


class UpdateMapButton(ObjectAction):
    name = 'update'
    label = 'Update from file'
    permissions_required = {'change'}
    url_kwargs = ['pk']
    template_name = 'netbox_monitor/buttons/map_update.html'


class ExportMapButton(ObjectAction):
    name = 'export'
    label = 'Export'
    url_kwargs = ['pk']
    template_name = 'netbox_monitor/buttons/map_export.html'


class DownloadRevisionButton(ObjectAction):
    name = 'download'
    label = 'Download file'
    url_kwargs = ['pk']
    template_name = 'netbox_monitor/buttons/revision_download.html'


class RollbackRevisionButton(ObjectAction):
    name = 'rollback'
    label = 'Roll back to this revision'
    url_kwargs = ['pk']
    template_name = 'netbox_monitor/buttons/revision_rollback.html'

    @classmethod
    def get_context(cls, context, obj):
        return {'object': obj}


def _read_upload(request, form):
    """File tải lên -> (bytes, topology) hoặc thêm lỗi vào form."""
    from .netmap_formats import MAX_FILE, MapFormatError, parse
    f = form.cleaned_data['file']
    if f.size > MAX_FILE:
        form.add_error('file', f'File too large (max {MAX_FILE // 1024 // 1024} MB)')
        return None, None
    data = f.read()
    try:
        return data, parse(data, f.name, form.cleaned_data.get('page') or '')
    except MapFormatError as exc:
        form.add_error('file', str(exc))
    except Exception as exc:                       # file hỏng kiểu lạ: báo lỗi, không lộ traceback
        form.add_error('file', f'Cannot read this file: {type(exc).__name__}')
    return None, None


def _same_map(topo):
    """Map đã có cùng thiết bị + cùng cặp nối (so với file nhập gần nhất HOẶC trạng thái hiện tại trong NetBox)."""
    from .netmap_apply import current_topology
    from .netmap_formats import fingerprint
    exact, loose = fingerprint(topo), fingerprint(topo, interfaces=False)
    for netmap in NetworkMap.objects.select_related('site', 'current_revision')[:200]:
        rev = netmap.current_revision
        if rev and (rev.fingerprint == exact or fingerprint(rev.topology or {'nodes': [], 'links': []}, False) == loose):
            return netmap
        if fingerprint(current_topology(netmap), False) == loose:
            return netmap
    return None


def _new_revision(request, data, topo, form, **kwargs):
    import hashlib
    from .netmap_formats import fingerprint
    NetworkMapRevision.objects.filter(status='pending', created__lt=timezone.now() - timedelta(days=1)).delete()
    f = form.cleaned_data['file']
    rev = NetworkMapRevision(
        file_name=os.path.basename(f.name)[:255], file_format=topo['format'][:50], file_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(), content=data, fingerprint=fingerprint(topo), topology=topo,
        user=request.user, comment=form.cleaned_data.get('comment') or '', status='pending',
        result={'options': {'status': form.cleaned_data.get('status') or 'active'}}, **kwargs)
    rev.save()
    return rev


@register_model_view(NetworkMap, 'list', path='', detail=False)
class NetworkMapListView(generic.ObjectListView):
    queryset = NetworkMap.objects.select_related('site', 'current_revision').annotate(
        revision_count=Count('revisions', filter=Q(revisions__status='applied')))
    table = tables.NetworkMapTable
    filterset = filtersets.NetworkMapFilterSet
    filterset_form = forms.NetworkMapFilterForm
    actions = (ImportMapButton, BuildMapButton, BulkExport, BulkDelete)


@register_model_view(NetworkMap)
class NetworkMapView(generic.ObjectView):
    queryset = NetworkMap.objects.select_related('site', 'current_revision', 'current_revision__user')
    template_name = 'generic/object.html'
    actions = (UpdateMapButton, ExportMapButton, EditObject, DeleteObject)
    layout = layout.SimpleLayout(
        left_panels=[ui.NetworkMapPanel(title='Network map'), CommentsPanel()],
        right_panels=[TemplatePanel('netbox_monitor/panels/networkmap_stats.html'), TagsPanel(),
                      CustomFieldsPanel()],
        bottom_panels=[
            TemplatePanel('netbox_monitor/panels/networkmap_canvas.html'),
            ObjectsTablePanel(model='netbox_monitor.NetworkMapRevision', title='Revisions',
                              filters={'map_id': lambda ctx: ctx['object'].pk}),
        ],
    )

    def get_extra_context(self, request, instance):
        from dcim.models import Cable, Interface
        devs = Device.objects.filter(site=instance.site)
        owned = instance.owned_objects.values('object_type__model').annotate(n=Count('id'))
        return {
            'map_devices': devs.count(),
            'map_cables': Cable.objects.filter(terminations___device__site=instance.site).distinct().count(),
            'map_interfaces': Interface.objects.filter(device__site=instance.site).count(),
            'map_owned': {o['object_type__model']: o['n'] for o in owned},
            'map_pending': instance.revisions.filter(status='pending', user=request.user).first(),
            'map_data_url': reverse('plugins:netbox_monitor:map_data') + f'?site={instance.site_id}&all=1&map={instance.pk}',
        }


class NetworkMapBuildView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Dựng Network map cho site chưa có map, từ Device + Cable đang có (Scan, Zabbix import, nhập tay). Map chỉ là
    lớp xem: không tạo / xoá đối tượng NetBox nào."""
    permission_required = ('netbox_monitor.add_networkmap', 'dcim.view_device', 'dcim.view_cable')
    template_name = 'netbox_monitor/networkmap_build.html'

    def get(self, request):
        from dcim.models import Cable
        sites = []
        for site in Site.objects.restrict(request.user, 'view').filter(network_map__isnull=True).order_by('name'):
            n_dev = Device.objects.filter(site=site).count()
            n_cab = Cable.objects.filter(terminations___device__site=site).distinct().count()
            sites.append({'site': site, 'devices': n_dev, 'cables': n_cab})
        return render(request, self.template_name, {
            'sites': sites, 'return_url': reverse('plugins:netbox_monitor:networkmap_list'),
            'maps': NetworkMap.objects.select_related('site')})

    def post(self, request):
        from .netmap_apply import build_from_netbox
        ids = [int(x) for x in request.POST.getlist('site') if x.isdigit()]
        made = []
        for site in Site.objects.restrict(request.user, 'view').filter(pk__in=ids, network_map__isnull=True):
            netmap, created = build_from_netbox(site, request.user)
            if created:
                made.append(netmap)
        if not made:
            messages.info(request, 'Chọn ít nhất một site chưa có map.')
            return redirect('plugins:netbox_monitor:networkmap_build')
        messages.success(request, f'Built {len(made)} network map(s): ' + ', '.join(m.name for m in made))
        return redirect(made[0].get_absolute_url() if len(made) == 1 else
                        reverse('plugins:netbox_monitor:networkmap_list'))


@register_model_view(NetworkMap, 'edit')
class NetworkMapEditView(generic.ObjectEditView):
    queryset = NetworkMap.objects.all()
    form = forms.NetworkMapForm


@register_model_view(NetworkMap, 'delete')
class NetworkMapDeleteView(generic.ObjectDeleteView):
    queryset = NetworkMap.objects.all()


@register_model_view(NetworkMap, 'bulk_delete', path='delete', detail=False)
class NetworkMapBulkDeleteView(generic.BulkDeleteView):
    queryset = NetworkMap.objects.all()
    filterset = filtersets.NetworkMapFilterSet
    table = tables.NetworkMapTable


@register_model_view(NetworkMap, 'add', detail=False)
class NetworkMapImportView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Bước 1: tải file lên. Đã có map trong NetBox thì sơ đồ mới bắt buộc thành site mới."""
    permission_required = MAP_IMPORT_PERMS
    template_name = 'netbox_monitor/networkmap_upload.html'

    def _form(self, data=None, files=None):
        return forms.NetworkMapImportForm(data, files, require_new_site=NetworkMap.objects.exists())

    def get(self, request):
        return render(request, self.template_name, {
            'form': self._form(), 'maps': NetworkMap.objects.select_related('site'),
            'return_url': reverse('plugins:netbox_monitor:networkmap_list'), 'mode': 'import'})

    def post(self, request):
        form = self._form(request.POST, request.FILES)
        if form.is_valid():
            data, topo = _read_upload(request, form)
            if topo is not None:
                same = _same_map(topo)
                if same:
                    messages.info(request, f'This file has the same devices and links as network map "{same}" '
                                           '- nothing to import. To change positions or details use "Update from '
                                           'file" on that map.')
                    return redirect(same.get_absolute_url())
                rev = _new_revision(request, data, topo, form, kind='import',
                                    target_site=form.cleaned_data.get('site'),
                                    new_site_name=form.cleaned_data.get('new_site') or '',
                                    new_map_name=form.cleaned_data['name'])
                rev.result['options']['double'] = NetworkMap.objects.exists()
                rev.save(update_fields=['result'])
                return redirect(rev.get_absolute_url())
        return render(request, self.template_name, {
            'form': form, 'maps': NetworkMap.objects.select_related('site'),
            'return_url': reverse('plugins:netbox_monitor:networkmap_list'), 'mode': 'import'})


@register_model_view(NetworkMap, 'update')
class NetworkMapUpdateView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = MAP_CHANGE_PERMS
    template_name = 'netbox_monitor/networkmap_upload.html'

    def get(self, request, pk):
        netmap = get_object_or_404(NetworkMap.objects.restrict(request.user, 'change'), pk=pk)
        return render(request, self.template_name, {'form': forms.NetworkMapUpdateForm(), 'object': netmap,
                                                    'return_url': netmap.get_absolute_url(), 'mode': 'update'})

    def post(self, request, pk):
        netmap = get_object_or_404(NetworkMap.objects.restrict(request.user, 'change'), pk=pk)
        form = forms.NetworkMapUpdateForm(request.POST, request.FILES)
        if form.is_valid():
            data, topo = _read_upload(request, form)
            if topo is not None:
                rev = _new_revision(request, data, topo, form, kind='update', map=netmap)
                return redirect(rev.get_absolute_url())
        return render(request, self.template_name, {'form': form, 'object': netmap,
                                                    'return_url': netmap.get_absolute_url(), 'mode': 'update'})


@register_model_view(NetworkMap, 'export')
class NetworkMapExportView(LoginRequiredMixin, View):
    def get(self, request, pk):
        from .netmap_apply import current_topology, to_drawio, to_json
        netmap = get_object_or_404(NetworkMap.objects.restrict(request.user, 'view'), pk=pk)
        if not request.user.has_perms(MAP_PERMS):
            return HttpResponse(status=403)
        topo = current_topology(netmap)
        fmt = request.GET.get('format', 'drawio')
        base = re.sub(r'[^\w.-]+', '_', netmap.name)[:60] or 'network-map'
        if fmt == 'json':
            resp = HttpResponse(to_json(netmap, topo), content_type='application/json; charset=utf-8')
            resp['Content-Disposition'] = f'attachment; filename="{base}.json"'
        else:
            resp = HttpResponse(to_drawio(netmap, topo), content_type='application/xml; charset=utf-8')
            resp['Content-Disposition'] = f'attachment; filename="{base}.drawio"'
        return resp


class NetworkMapPendingView(LoginRequiredMixin, View):
    """Xem trước + xác nhận một file vừa tải lên (nhập mới / cập nhật / rollback).
    Nhập mới khi NetBox ĐÃ có map (sơ đồ khác) -> xác nhận 2 lần, lần 2 phải gõ đúng tên site mới."""
    template_name = 'netbox_monitor/networkmap_pending.html'

    def _get(self, request, pk):
        rev = get_object_or_404(NetworkMapRevision, pk=pk, status='pending')
        if rev.user_id != request.user.pk:
            # chỉ người tải lên mới xác nhận được (file có thể chứa thông tin họ chưa muốn công bố)
            raise PermissionDenied('Only the user who uploaded this file can confirm it.')
        perms = MAP_CHANGE_PERMS if rev.map_id else MAP_IMPORT_PERMS
        if not request.user.has_perms(perms):
            raise PermissionDenied('Missing permissions to apply network maps.')
        return rev

    def _factory(self, rev):
        from dcim.models import Site
        from .netmap_apply import new_site_slug

        def make():
            if rev.map_id:
                return NetworkMap.objects.select_for_update().get(pk=rev.map_id)
            site = rev.target_site
            if site is None:
                site = Site(name=rev.new_site_name, slug=new_site_slug(rev.new_site_name), status='active',
                            description=f'Created from network map file {rev.file_name}')
                site.full_clean()
                site.save()
            netmap = NetworkMap(name=rev.new_map_name or site.name, site=site,
                                description=f'Imported from {rev.file_name}')
            netmap.full_clean()
            netmap.save()
            return netmap
        return make

    def _context(self, request, rev):
        from .netmap_apply import dry_run
        opts = (rev.result or {}).get('options') or {}
        plan, error = None, None
        try:
            plan = dry_run(self._factory(rev), rev.topology, request=request, status=opts.get('status', 'active'))
        except Exception as exc:
            error = f'{type(exc).__name__}: {exc}'[:500]
        double = rev.kind == 'import' and opts.get('double')
        counts = (plan or {}).get('counts') or {}
        return {
            'object': rev, 'rev': rev, 'topo': rev.topology, 'plan': plan, 'error': error, 'opts': opts,
            'double': double, 'step': rev.confirm_step,
            'maps': NetworkMap.objects.select_related('site', 'current_revision') if double else None,
            'deletes': sum(v for k, v in counts.items() if k.endswith('_deleted')),
            'creates': sum(v for k, v in counts.items() if k.endswith('_created')),
            'return_url': rev.map.get_absolute_url() if rev.map_id else reverse('plugins:netbox_monitor:networkmap_list'),
        }

    def get(self, request, pk):
        rev = self._get(request, pk)
        return render(request, self.template_name, self._context(request, rev))

    def post(self, request, pk):
        from django.db import transaction
        from django.db.models import Max
        from .netmap_apply import apply
        rev = self._get(request, pk)
        action = request.POST.get('action')
        back = rev.map.get_absolute_url() if rev.map_id else reverse('plugins:netbox_monitor:networkmap_list')
        if action == 'discard':
            rev.status = 'discarded'
            rev.content = b''
            rev.save()
            messages.info(request, f'Upload "{rev.file_name}" discarded. Nothing was changed.')
            return redirect(back)
        opts = (rev.result or {}).get('options') or {}
        double = rev.kind == 'import' and opts.get('double')
        if action == 'confirm1' and double and rev.confirm_step == 0:
            if request.POST.get('understand') != '1':
                messages.error(request, 'Tick the box to confirm you really want to upload a different map.')
            else:
                rev.confirm_step = 1
                rev.save(update_fields=['confirm_step'])
            return redirect(rev.get_absolute_url())
        if action != 'apply':
            return redirect(rev.get_absolute_url())
        if double and (rev.confirm_step != 1 or request.POST.get('confirm_name', '').strip() != rev.new_site_name):
            messages.error(request, 'Second confirmation failed: type the new site name exactly as shown.')
            return redirect(rev.get_absolute_url())
        try:
            with transaction.atomic():
                netmap = self._factory(rev)()
                result = apply(netmap, rev.topology, status=opts.get('status', 'active'))
                result['options'] = opts
                last = netmap.revisions.filter(status='applied').aggregate(n=Max('number'))['n'] or 0
                rev.map, rev.number, rev.status, rev.applied = netmap, last + 1, 'applied', timezone.now()
                rev.result = result
                rev.save()
                netmap.snapshot()
                layout_ = dict(netmap.layout or {}) if not result['layout'] else {}
                layout_.update(result['layout'])
                netmap.layout = layout_
                netmap.current_revision = rev
                netmap.save()
        except Exception as exc:
            messages.error(request, f'Apply failed, nothing was changed: {type(exc).__name__}: {exc}'[:500])
            return redirect(rev.get_absolute_url())
        c = result['counts']
        n = lambda kind: (c.get(f'{kind}_created', 0), c.get(f'{kind}_deleted', 0))
        messages.success(request, f'Network map "{netmap}" revision #{rev.number} applied: '
                                  f'devices +{n("device")[0]} −{n("device")[1]}, cables +{n("cable")[0]} '
                                  f'−{n("cable")[1]}, interfaces +{n("interface")[0]} −{n("interface")[1]}'
                                  + (f' · {len(result["warnings"])} warning(s)' if result['warnings'] else ''))
        return redirect(netmap.get_absolute_url())


@register_model_view(NetworkMapRevision, 'list', path='', detail=False)
class NetworkMapRevisionListView(generic.ObjectListView):
    queryset = NetworkMapRevision.objects.filter(status__in=['applied', 'failed']).select_related(
        'map', 'map__current_revision', 'user').defer('content').order_by('-number')
    table = tables.NetworkMapRevisionTable
    filterset = filtersets.NetworkMapRevisionFilterSet
    filterset_form = forms.NetworkMapRevisionFilterForm
    actions = (BulkExport,)


@register_model_view(NetworkMapRevision)
class NetworkMapRevisionView(generic.ObjectView):
    queryset = NetworkMapRevision.objects.exclude(status='pending').select_related('map', 'user', 'rollback_of')
    template_name = 'generic/object.html'
    actions = (DownloadRevisionButton, RollbackRevisionButton)
    layout = layout.SimpleLayout(
        left_panels=[ui.NetworkMapRevisionPanel(title='Revision'), ui.NetworkMapFilePanel(title='Source file')],
        right_panels=[TemplatePanel('netbox_monitor/panels/revision_result.html')],
        bottom_panels=[TemplatePanel('netbox_monitor/panels/revision_changes.html'),
                       TemplatePanel('netbox_monitor/panels/revision_topology.html')],
    )


@register_model_view(NetworkMapRevision, 'download')
class NetworkMapRevisionDownloadView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_networkmaprevision'

    def get(self, request, pk):
        rev = get_object_or_404(NetworkMapRevision.objects.restrict(request.user, 'view'), pk=pk, status='applied')
        name = re.sub(r'[^\w.-]+', '_', rev.file_name or f'map-{rev.pk}')[:120]
        resp = HttpResponse(bytes(rev.content or b''), content_type='application/octet-stream')
        resp['Content-Disposition'] = f'attachment; filename="{name}"'
        resp['X-Content-Type-Options'] = 'nosniff'
        return resp


@register_model_view(NetworkMapRevision, 'rollback')
class NetworkMapRevisionRollbackView(LoginRequiredMixin, PermissionRequiredMixin, View):
    """Tạo bản chờ xác nhận chứa topology của revision cũ -> trang xem trước thay đổi -> Apply."""
    permission_required = MAP_CHANGE_PERMS

    def get(self, request, pk):
        rev = get_object_or_404(NetworkMapRevision.objects.restrict(request.user, 'view'), pk=pk, status='applied')
        if rev.is_current:
            messages.info(request, f'Revision #{rev.number} is already the current revision.')
            return redirect(rev.get_absolute_url())
        # GET chỉ tạo bản xem trước (chưa đổi gì); bấm lại -> dùng lại bản chờ cũ, không sinh thêm
        old = NetworkMapRevision.objects.filter(map=rev.map, kind='rollback', rollback_of=rev, status='pending',
                                                user=request.user).first()
        if old:
            return redirect(old.get_absolute_url())
        new = NetworkMapRevision.objects.create(
            map=rev.map, kind='rollback', rollback_of=rev, status='pending', file_name=rev.file_name,
            file_format=rev.file_format, file_size=rev.file_size, sha256=rev.sha256, content=bytes(rev.content or b''),
            fingerprint=rev.fingerprint, topology=rev.topology, user=request.user,
            comment=f'Rollback to revision #{rev.number}',
            result={'options': {'status': ((rev.result or {}).get('options') or {}).get('status', 'active')}})
        return redirect(new.get_absolute_url())


# bật / tắt hàng loạt cho các model có trường enabled
for _model in (TagJob, Trigger, WebCheck, Action, MonitorProfile):
    _register_toggle(_model)
