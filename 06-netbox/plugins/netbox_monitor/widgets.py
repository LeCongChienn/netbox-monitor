# Widget cho Dashboard trang chủ NetBox (Thêm widget -> chọn "netbox_monitor....")
from collections import Counter
from datetime import timedelta

from django import forms
from django.template.loader import render_to_string
from django.utils import timezone

from extras.dashboard.utils import register_widget
from extras.dashboard.widgets import DashboardWidget, WidgetConfigForm

from .charts import PERIODS, line_chart, series
from .choices import SEVERITY_LEVEL, SeverityChoices
from .models import Item, Problem
from .utils import fmt_value


@register_widget
class ProblemsWidget(DashboardWidget):
    default_title = 'Monitor · Problems'
    description = 'Active problems by severity (like Zabbix "Problems")'
    default_config = {'min_severity': 'info', 'limit': 10}
    width, height = 6, 4

    class ConfigForm(WidgetConfigForm):
        min_severity = forms.ChoiceField(choices=SeverityChoices, label='Minimum severity')
        limit = forms.IntegerField(min_value=1, max_value=100, label='Rows')

    def render(self, request):
        min_lv = SEVERITY_LEVEL.get(self.config.get('min_severity', 'info'), 1)
        active = [p for p in Problem.objects.filter(resolved__isnull=True).prefetch_related('object')
                  if p.level >= min_lv]
        cnt = Counter(p.severity for p in active)
        active.sort(key=lambda p: (-p.level, p.started))
        return render_to_string('netbox_monitor/widgets/problems.html', {
            'counts': [(v, lbl, color, cnt.get(v, 0)) for v, lbl, color in SeverityChoices.CHOICES
                       if SEVERITY_LEVEL[v] >= min_lv],
            'problems': active[:int(self.config.get('limit', 10))],
            'total': len(active),
        })


@register_widget
class TopWidget(DashboardWidget):
    default_title = 'Monitor · Top'
    description = 'Top hosts by resource usage (CPU / RAM / disk / latency)'
    default_config = {'metric': 'cpu', 'count': 5}
    width, height = 4, 3
    METRICS = (('cpu', 'CPU'), ('mem', 'RAM'), ('disk', 'Disk (fullest filesystem)'),
               ('icmp.rtt', 'Ping (ms)'), ('tcp.rtt', 'TCP connect (ms)'), ('web.time', 'Web response (ms)'))

    class ConfigForm(WidgetConfigForm):
        metric = forms.ChoiceField(choices=(('cpu', 'CPU'), ('mem', 'RAM'), ('disk', 'Disk'),
                                            ('icmp.rtt', 'Ping'), ('tcp.rtt', 'TCP connect'),
                                            ('web.time', 'Web response')), label='Metric')
        count = forms.IntegerField(min_value=1, max_value=30, label='Hosts')

    def render(self, request):
        metric = self.config.get('metric', 'cpu')
        fresh = timezone.now() - timedelta(minutes=5)
        qs = Item.objects.filter(last_value__isnull=False, last_clock__gte=fresh)
        qs = qs.filter(key__startswith='disk[') if metric == 'disk' else qs.filter(key=metric)
        best = {}
        for it in qs.prefetch_related('object').order_by('-last_value'):
            best.setdefault((it.object_type_id, it.object_id), it)       # mỗi host 1 dòng (giá trị cao nhất)
        rows = list(best.values())[:int(self.config.get('count', 5))]
        return render_to_string('netbox_monitor/widgets/top.html', {
            'rows': [(it.object, it, fmt_value(it.last_value, it.units),
                      min(100, it.last_value) if it.units == '%' else None) for it in rows],
            'label': dict(self.METRICS).get(metric, metric),
        })


@register_widget
class ItemGraphWidget(DashboardWidget):
    default_title = 'Monitor · Graph'
    description = 'Graph of one item (ID from the item page / Latest data)'
    default_config = {'item_id': None, 'period': '24h'}
    width, height = 6, 4

    class ConfigForm(WidgetConfigForm):
        item_id = forms.IntegerField(label='Item ID', help_text='Số cuối trên URL /plugins/monitor/items/<ID>/')
        period = forms.ChoiceField(choices=[(p, p) for p in PERIODS], label='Period')

    def render(self, request):
        item = Item.objects.filter(pk=self.config.get('item_id')).first()
        if not item:
            return '<div class="text-secondary p-2">No item selected: click the widget gear and enter an Item ID.</div>'
        period = self.config.get('period', '24h')
        points, band = series(item, period)
        return render_to_string('netbox_monitor/widgets/graph.html', {
            'item': item, 'period': period, 'last': fmt_value(item.last_value, item.units),
            'chart': line_chart(points, band, item.units, width=600, height=220, period=period),
        })


@register_widget
class SlaWidget(DashboardWidget):
    default_title = 'Monitor · SLA'
    description = 'Lowest availability over 7 / 30 days'
    default_config = {'days': 30, 'target': 99.9, 'count': 8}
    width, height = 4, 4

    class ConfigForm(WidgetConfigForm):
        days = forms.ChoiceField(choices=(('1', '1 day'), ('7', '7 days'), ('30', '30 days'), ('90', '90 days')),
                                 label='Period')
        target = forms.FloatField(min_value=0, max_value=100, label='SLA target (%)')
        count = forms.IntegerField(min_value=1, max_value=50, label='Rows')

    def render(self, request):
        from .reports import sla_report
        rep = sla_report(int(self.config.get('days', 30)), target=float(self.config.get('target', 99.9)))
        return render_to_string('netbox_monitor/widgets/sla.html', {
            'rep': rep, 'rows': rep['rows'][:int(self.config.get('count', 8))],
        })
