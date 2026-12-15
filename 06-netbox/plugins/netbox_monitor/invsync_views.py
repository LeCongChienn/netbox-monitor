"""Giao diện Inventory sync: nguồn, lần chạy, duyệt thay đổi, cài đặt — mọi thao tác bằng chuột.

NetBox chỉ GHI NHẬN yêu cầu (InventoryRun status=queued); collector (10-collector) tự lấy việc qua API.
"""
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.shortcuts import redirect, render
from django.template import loader
from django.urls import reverse
from django.utils import timezone
from django.views import View
from django_tables2 import RequestConfig

from dcim.models import Device
from extras.ui.panels import CustomFieldsPanel, TagsPanel
from netbox.object_actions import AddObject, BulkDelete, BulkExport, DeleteObject, EditObject, ObjectAction
from netbox.ui import layout
from netbox.ui.panels import CommentsPanel, TemplatePanel
from netbox.views import generic
from utilities.views import register_model_view
from virtualization.models import VirtualMachine

from . import filtersets, forms, invsync, tables, ui
from .models import (
    INVENTORY_POLICY, InventoryChange, InventoryDecision, InventoryRun, InventorySettings, InventorySource,
)
from .views import BulkToggle, _register_toggle, _safe_return

OVERVIEW = 'plugins:netbox_monitor:inventory'


class _PostButton(ObjectAction):
    """Nút gửi POST (có CSRF) — ObjectAction gốc render không kèm request nên phải tự render."""

    @classmethod
    def render(cls, context, obj, **kwargs):
        ctx = {'perms': context['perms'], 'object': obj, 'label': cls.label, 'return_url': context['request'].path,
               **cls.get_context(context, obj), **kwargs}
        return loader.render_to_string(cls.template_name, ctx, request=context['request'])


class TestSourceButton(_PostButton):
    name = 'test'
    label = 'Test connection'
    permissions_required = set()
    template_name = 'netbox_monitor/buttons/inventory_source_run.html'

    @classmethod
    def get_context(cls, context, obj):
        return {'settings': InventorySettings.load()}


class RunAgainButton(_PostButton):
    name = 'again'
    label = 'Run again'
    permissions_required = set()
    template_name = 'netbox_monitor/buttons/inventory_run_again.html'


# =====================================================================================================
#  Tổng quan
# =====================================================================================================
def _object_counts():
    out = {}
    for key, model, url in (('device', Device, '/dcim/devices/'),
                            ('vm', VirtualMachine, '/virtualization/virtual-machines/')):
        agg = model.objects.aggregate(
            synced=Count('pk', filter=Q(tags__slug='auto-sync'), distinct=True),
            review=Count('pk', filter=Q(tags__slug='needs-review'), distinct=True),
            stale=Count('pk', filter=Q(tags__slug='stale'), distinct=True))
        out[key] = {**agg, 'url': url}
    return out


class InventoryOverviewView(PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_inventoryrun'

    def get(self, request):
        s = InventorySettings.load()
        runs = InventoryRun.objects.restrict(request.user, 'view').prefetch_related('sources').select_related(
            'requested_by')[:8]
        active = InventoryRun.objects.filter(status__in=('queued', 'running')).exists()
        sources = InventorySource.objects.restrict(request.user, 'view').select_related('site')
        pending = invsync.pending_changes(InventoryChange.objects.all()).count()
        last = InventoryRun.objects.filter(status__in=('done', 'failed', 'aborted')).exclude(mode='test').first()
        return render(request, 'netbox_monitor/inventory_overview.html', {
            'settings': s, 'runs': runs, 'active': active, 'sources': sources, 'pending': pending,
            'last': last, 'objects': _object_counts(), 'enabled_count': sum(1 for x in sources if x.enabled),
            'heartbeat_age': (timezone.now() - s.heartbeat).total_seconds() if s.heartbeat else None,
        })


class InventoryRunNowView(LoginRequiredMixin, View):
    """POST mode=dry_run|apply|test [source=<id>...] -> xếp hàng một lần chạy."""

    def post(self, request):
        if not request.user.has_perm('netbox_monitor.add_inventoryrun'):
            raise PermissionDenied
        mode = request.POST.get('mode', 'dry_run')
        if mode not in dict(InventoryRun.MODES):
            mode = 'dry_run'
        back = _safe_return(request, reverse(OVERVIEW))
        s = InventorySettings.load()
        if mode == 'apply' and not s.allow_apply:
            messages.error(request, 'Writing to NetBox is disabled. Enable "Allow writing to NetBox" in Inventory '
                                    'settings first (after checking some dry-run reports).')
            return redirect(back)
        ids = [x for x in request.POST.getlist('source') if str(x).isdigit()]
        sources = list(InventorySource.objects.restrict(request.user, 'view').filter(pk__in=ids)) if ids else []
        if not ids and not InventorySource.objects.filter(enabled=True).exists():
            messages.warning(request, 'No enabled source yet: add a vCenter / Proxmox / BMC source first.')
            return redirect(reverse('plugins:netbox_monitor:inventorysource_add'))
        run, created = invsync.queue_run(request.user, mode, sources)
        label = dict(InventoryRun.MODES)[mode]
        if created:
            msg = f'{label} queued as run #{run.pk}. The collector picks it up within ~30 seconds.'
            if not s.collector_online:
                msg += ' ⚠ The collector looks offline — start it: cd 10-collector && docker compose up -d'
                messages.warning(request, msg)
            else:
                messages.success(request, msg)
        else:
            messages.info(request, f'The same {label.lower()} is already waiting (run #{run.pk}).')
        return redirect(run.get_absolute_url() if request.POST.get('follow') else back)


# =====================================================================================================
#  Duyệt thay đổi
# =====================================================================================================
class InventoryPendingView(PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_inventoryrun'

    def get(self, request):
        qs = invsync.pending_changes(InventoryChange.objects.all())
        kind = request.GET.get('kind')
        if kind:
            qs = qs.filter(kind=kind)
        table = tables.InventoryChangeTable(qs, orderable=False)
        RequestConfig(request, paginate={'per_page': 100}).configure(table)
        kinds = (invsync.pending_changes(InventoryChange.objects.all()).values('kind').annotate(n=Count('pk'))
                 .order_by('kind'))
        last = InventoryRun.objects.filter(status__in=('done', 'failed')).exclude(mode='test').first()
        attention = last.changes.filter(status__in=('info', 'failed')) if last else InventoryChange.objects.none()
        att_table = tables.InventoryChangeTable(attention, orderable=False, exclude=('pk',))
        RequestConfig(request, paginate={'per_page': 50}).configure(att_table)
        return render(request, 'netbox_monitor/inventory_pending.html', {
            'table': table, 'kinds': [(k['kind'], INVENTORY_POLICY.get(k['kind'], (k['kind'],))[0], k['n'])
                                      for k in kinds],
            'kind': kind, 'attention': att_table, 'attention_count': attention.count(), 'last': last,
            'settings': InventorySettings.load(),
        })


class InventoryDecideView(LoginRequiredMixin, View):
    """POST pk=<change id>... decision=approved|rejected [apply_now=1]."""

    def post(self, request):
        if not request.user.has_perm('netbox_monitor.add_inventorydecision'):
            raise PermissionDenied
        decision = request.POST.get('decision')
        if decision not in ('approved', 'rejected'):
            return redirect(reverse('plugins:netbox_monitor:inventory_pending'))
        pks = [x for x in request.POST.getlist('pk') if str(x).isdigit()]
        n = 0
        for ch in InventoryChange.objects.filter(pk__in=pks):
            InventoryDecision.objects.update_or_create(
                kind=ch.kind, key=ch.key,
                defaults={'decision': decision, 'summary': ch.summary, 'user': request.user, 'consumed_run': None})
            n += 1
        if not n:
            messages.info(request, 'Select at least one change.')
            return redirect(reverse('plugins:netbox_monitor:inventory_pending'))
        verb = 'Approved' if decision == 'approved' else 'Rejected'
        if decision == 'approved' and request.POST.get('apply_now'):
            s = InventorySettings.load()
            if s.allow_apply and request.user.has_perm('netbox_monitor.add_inventoryrun'):
                run, _ = invsync.queue_run(request.user, 'apply')
                messages.success(request, f'{verb} {n} change(s). Apply run #{run.pk} queued.')
                return redirect(run.get_absolute_url())
            messages.warning(request, f'{verb} {n} change(s). Writing to NetBox is disabled in settings, so they '
                                      'will be applied by the first apply run after you enable it.')
        else:
            messages.success(request, f'{verb} {n} change(s).'
                             + (' They are applied by the next apply run.' if decision == 'approved' else
                                ' Later runs skip them.'))
        return redirect(reverse('plugins:netbox_monitor:inventory_pending'))


class InventoryDecisionsView(PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.view_inventorydecision'

    def get(self, request):
        table = tables.InventoryDecisionTable(InventoryDecision.objects.select_related('user', 'consumed_run'),
                                              orderable=False)
        RequestConfig(request, paginate={'per_page': 100}).configure(table)
        return render(request, 'netbox_monitor/inventory_decisions.html', {'table': table})

    def post(self, request):
        """Huỷ quyết định (thay đổi sẽ lại hiện trong danh sách chờ duyệt ở lần chạy sau)."""
        if not request.user.has_perm('netbox_monitor.delete_inventorydecision'):
            raise PermissionDenied
        pks = [x for x in request.POST.getlist('pk') if str(x).isdigit()]
        n, _ = InventoryDecision.objects.filter(pk__in=pks).delete()
        messages.success(request, f'Removed {n} decision(s).')
        return redirect(reverse('plugins:netbox_monitor:inventory_decisions'))


# =====================================================================================================
#  Cài đặt (một dòng duy nhất)
# =====================================================================================================
class InventorySettingsView(generic.ObjectEditView):
    queryset = InventorySettings.objects.all()
    form = forms.InventorySettingsForm
    template_name = 'netbox_monitor/inventory_settings.html'

    def get_object(self, **kwargs):
        return InventorySettings.load()

    def get_return_url(self, request, obj=None):
        return _safe_return(request, reverse(OVERVIEW))


# =====================================================================================================
#  Nguồn (vCenter / Proxmox / BMC / chassis)
# =====================================================================================================
@register_model_view(InventorySource, 'list', path='', detail=False)
class InventorySourceListView(generic.ObjectListView):
    queryset = InventorySource.objects.select_related('site').prefetch_related('tags')
    table = tables.InventorySourceTable
    filterset = filtersets.InventorySourceFilterSet
    filterset_form = forms.InventorySourceFilterForm
    actions = (AddObject, BulkExport, BulkToggle, BulkDelete)


@register_model_view(InventorySource)
class InventorySourceView(generic.ObjectView):
    queryset = InventorySource.objects.select_related('site')
    template_name = 'generic/object.html'
    actions = (TestSourceButton, EditObject, DeleteObject)
    layout = layout.SimpleLayout(
        left_panels=[ui.InventorySourcePanel(title='Inventory source'), ui.InventorySourceStatusPanel(title='Last collection'),
                     TagsPanel(), CommentsPanel()],
        right_panels=[TemplatePanel('netbox_monitor/panels/inventory_source_help.html'), CustomFieldsPanel()],
        bottom_panels=[TemplatePanel('netbox_monitor/panels/inventory_source_runs.html')],
    )

    def get_extra_context(self, request, instance):
        return {'runs': instance.runs.select_related('requested_by').order_by('-created')[:10]}


@register_model_view(InventorySource, 'add', detail=False)
@register_model_view(InventorySource, 'edit')
class InventorySourceEditView(generic.ObjectEditView):
    queryset = InventorySource.objects.all()
    form = forms.InventorySourceForm
    template_name = 'netbox_monitor/inventorysource_edit.html'


@register_model_view(InventorySource, 'delete')
class InventorySourceDeleteView(generic.ObjectDeleteView):
    queryset = InventorySource.objects.all()


@register_model_view(InventorySource, 'bulk_delete', path='delete', detail=False)
class InventorySourceBulkDeleteView(generic.BulkDeleteView):
    queryset = InventorySource.objects.all()
    filterset = filtersets.InventorySourceFilterSet
    table = tables.InventorySourceTable


_register_toggle(InventorySource)


# =====================================================================================================
#  Lần chạy
# =====================================================================================================
@register_model_view(InventoryRun, 'list', path='', detail=False)
class InventoryRunListView(generic.ObjectListView):
    queryset = InventoryRun.objects.select_related('requested_by').prefetch_related('sources')
    table = tables.InventoryRunTable
    filterset = filtersets.InventoryRunFilterSet
    filterset_form = forms.InventoryRunFilterForm
    actions = (BulkDelete,)
    template_name = 'netbox_monitor/inventoryrun_list.html'

    def get_extra_context(self, request):
        return {'settings': InventorySettings.load()}


@register_model_view(InventoryRun)
class InventoryRunView(generic.ObjectView):
    queryset = InventoryRun.objects.select_related('requested_by').prefetch_related('sources')
    template_name = 'generic/object.html'
    actions = (RunAgainButton, DeleteObject)
    layout = layout.SimpleLayout(
        left_panels=[ui.InventoryRunPanel(title='Inventory run')],
        right_panels=[TemplatePanel('netbox_monitor/panels/inventory_run_result.html')],
        bottom_panels=[TemplatePanel('netbox_monitor/panels/inventory_run_changes.html'),
                       TemplatePanel('netbox_monitor/panels/inventory_run_report.html')],
    )

    def get_extra_context(self, request, instance):
        by_status = []
        for st, label in InventoryChange.STATUS:
            qs = instance.changes.filter(status=st)
            n = qs.count()
            if n:
                t = tables.InventoryChangeTable(qs[:500], orderable=False,
                                                exclude=('run',) + (() if st == 'pending' else ('pk',)) +
                                                (() if st == 'failed' else ('error',)))
                by_status.append({'status': st, 'label': label, 'count': n, 'table': t,
                                  'color': InventoryChange.STATUS_COLOR.get(st)})
        sources = {str(s.pk): s for s in InventorySource.objects.all()}
        results = [{'source': sources.get(k), 'id': k, **v} for k, v in (instance.source_results or {}).items()]
        pending_ids = set(invsync.pending_changes(InventoryChange.objects.filter(run=instance))
                          .values_list('pk', flat=True))
        return {'groups': by_status, 'results': results, 'settings': InventorySettings.load(),
                'pending_open': len(pending_ids)}


@register_model_view(InventoryRun, 'delete')
class InventoryRunDeleteView(generic.ObjectDeleteView):
    queryset = InventoryRun.objects.all()


@register_model_view(InventoryRun, 'bulk_delete', path='delete', detail=False)
class InventoryRunBulkDeleteView(generic.BulkDeleteView):
    queryset = InventoryRun.objects.all()
    filterset = filtersets.InventoryRunFilterSet
    table = tables.InventoryRunTable
