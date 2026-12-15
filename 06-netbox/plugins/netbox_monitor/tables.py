import django_tables2 as tables

from netbox.tables import NetBoxTable, columns

from .models import (
    Action, InventoryChange, InventoryDecision, InventoryRun, InventorySource, Maintenance, MonitorProfile,
    MonitorTemplate, NetworkMap, NetworkMapRevision, Problem, SnmpCredential, SshCredential, SshHostKey, TagJob,
    Trigger, WebCheck,
)

HOST_LINK = """
{% if record.object %}<a href="{{ record.object.get_absolute_url }}">{{ record.object_repr }}</a>
{% else %}{{ record.object_repr }} <span class="text-muted">(deleted)</span>{% endif %}
"""
STATUS = """
{% if record.resolved %}<span class="badge text-bg-green">Resolved</span>
{% else %}<span class="badge text-bg-red">Active</span>{% endif %}
"""
ACK = """
{% if record.acknowledged %}<i class="mdi mdi-check-bold text-success" title="{{ record.ack_user }}: {{ record.ack_comment }}"></i>
{% else %}<span class="text-muted">—</span>{% endif %}
"""
OWNER = """
{% with o=record.owner %}{% if o %}<a href="{{ o.get_absolute_url }}">{{ o }}</a>{% endif %}{% endwith %}
"""


class MonitorTemplateTable(NetBoxTable):
    name = tables.Column(linkify=True)
    apply_to_all = columns.BooleanColumn(verbose_name='All hosts')
    platforms = columns.ManyToManyColumn(linkify_item=True)
    roles = columns.ManyToManyColumn(linkify_item=True)
    match_tags = columns.ManyToManyColumn(linkify_item=True, verbose_name='Host tags')
    trigger_count = tables.Column(verbose_name='Trigger', accessor='triggers__count', orderable=False,
                                  empty_values=())
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:monitortemplate_list')

    class Meta(NetBoxTable.Meta):
        model = MonitorTemplate
        fields = ('pk', 'id', 'name', 'description', 'apply_to_all', 'platforms', 'roles', 'match_tags',
                  'trigger_count', 'tags', 'created', 'last_updated')
        default_columns = ('name', 'description', 'apply_to_all', 'platforms', 'roles', 'match_tags', 'trigger_count')

    def render_trigger_count(self, record):
        return record.triggers.count()


class TriggerTable(NetBoxTable):
    name = tables.Column(linkify=True)
    owner = columns.TemplateColumn(template_code=OWNER, verbose_name='Assigned to', orderable=False)
    severity = columns.ChoiceFieldColumn()
    expression = tables.Column(verbose_name='Expression', orderable=False, empty_values=())
    enabled = columns.BooleanColumn()
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:trigger_list')

    class Meta(NetBoxTable.Meta):
        model = Trigger
        fields = ('pk', 'id', 'name', 'owner', 'item_key', 'operator', 'threshold', 'duration', 'recovery_threshold',
                  'expression', 'severity', 'enabled', 'description', 'tags', 'created', 'last_updated')
        default_columns = ('name', 'owner', 'expression', 'severity', 'enabled')


class MaintenanceTable(NetBoxTable):
    name = tables.Column(linkify=True)
    mode = columns.ChoiceFieldColumn()
    start = columns.DateTimeColumn()
    end = columns.DateTimeColumn()
    is_active = columns.BooleanColumn(verbose_name='Active', orderable=False)
    devices = columns.ManyToManyColumn(linkify_item=True)
    virtual_machines = columns.ManyToManyColumn(linkify_item=True)
    sites = columns.ManyToManyColumn(linkify_item=True)
    clusters = columns.ManyToManyColumn(linkify_item=True)
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:maintenance_list')

    class Meta(NetBoxTable.Meta):
        model = Maintenance
        fields = ('pk', 'id', 'name', 'description', 'mode', 'start', 'end', 'is_active', 'devices',
                  'virtual_machines', 'sites', 'clusters', 'tags', 'created', 'last_updated')
        default_columns = ('name', 'mode', 'start', 'end', 'is_active', 'devices', 'virtual_machines', 'sites',
                           'clusters')


class ActionTable(NetBoxTable):
    name = tables.Column(linkify=True)
    enabled = columns.BooleanColumn()
    min_severity = columns.ChoiceFieldColumn()
    notify_recovery = columns.BooleanColumn()
    contact_role = tables.Column(linkify=True)
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:action_list')

    class Meta(NetBoxTable.Meta):
        model = Action
        fields = ('pk', 'id', 'name', 'enabled', 'min_severity', 'notify_recovery', 'repeat_minutes', 'send_email',
                  'contact_role', 'emails', 'telegram_chat_ids', 'webhook_url', 'description', 'tags', 'created',
                  'last_updated')
        default_columns = ('name', 'enabled', 'min_severity', 'notify_recovery', 'repeat_minutes', 'send_email',
                           'contact_role', 'telegram_chat_ids', 'webhook_url')


class ProblemTable(NetBoxTable):
    started = columns.DateTimeColumn()
    resolved = columns.DateTimeColumn()
    status = columns.TemplateColumn(template_code=STATUS, verbose_name='Status', orderable=False)
    severity = columns.ChoiceFieldColumn()
    host = columns.TemplateColumn(template_code=HOST_LINK, verbose_name='Host', order_by=('object_repr',))
    name = tables.Column(linkify=True)
    duration = tables.Column(verbose_name='Duration', accessor='duration_display', orderable=False)
    acknowledged = columns.TemplateColumn(template_code=ACK, verbose_name='Ack')
    in_maintenance = columns.BooleanColumn(verbose_name='Maintenance')
    trigger = tables.Column(linkify=True)
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:problem_list')
    actions = columns.ActionsColumn(actions=('delete',))      # problem không sửa tay, chỉ acknowledge

    class Meta(NetBoxTable.Meta):
        model = Problem
        fields = ('pk', 'id', 'started', 'resolved', 'status', 'severity', 'host', 'name', 'opdata', 'duration',
                  'acknowledged', 'ack_user', 'ack_comment', 'in_maintenance', 'item_key', 'value', 'last_value',
                  'trigger', 'notified_at', 'tags', 'created', 'last_updated')
        default_columns = ('started', 'resolved', 'status', 'severity', 'host', 'name', 'opdata', 'duration',
                           'acknowledged')
        row_attrs = {'class': lambda record: '' if record.resolved else 'table-danger' if record.level >= 4 else ''}


WEB_STATUS = """{{ record.status_label }}"""
WEB_CERT = """{% with d=record.cert_days %}{% if d is not None %}<span class="{% if d < 3 %}text-danger{% elif d < 14 %}text-warning{% endif %}">{{ d }} days</span>{% else %}—{% endif %}{% endwith %}"""


class WebCheckTable(NetBoxTable):
    name = tables.Column(linkify=True)
    url = tables.TemplateColumn(template_code='<a href="{{ record.url }}" target="_blank" rel="noopener">{{ record.url|truncatechars:60 }}</a>')
    status = columns.TemplateColumn(template_code=WEB_STATUS, verbose_name='Status')
    last_code = tables.Column(verbose_name='HTTP')
    last_time = columns.TemplateColumn(template_code='{% if record.last_time is not None %}{{ record.last_time|floatformat:0 }} ms{% endif %}',
                                       verbose_name='Response time')
    cert_expiry = columns.TemplateColumn(template_code=WEB_CERT, verbose_name='SSL expires in')
    last_checked = columns.DateTimeColumn()
    enabled = columns.BooleanColumn()
    device = tables.Column(linkify=True)
    virtual_machine = tables.Column(linkify=True)
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:webcheck_list')

    class Meta(NetBoxTable.Meta):
        model = WebCheck
        fields = ('pk', 'id', 'name', 'url', 'status', 'last_code', 'last_time', 'cert_expiry', 'last_checked',
                  'last_error', 'method', 'expected_codes', 'match_text', 'enabled', 'device', 'virtual_machine',
                  'description', 'tags', 'created', 'last_updated')
        default_columns = ('name', 'url', 'status', 'last_code', 'last_time', 'cert_expiry', 'last_checked',
                           'last_error', 'enabled')

class SnmpCredentialTable(NetBoxTable):
    name = tables.Column(linkify=True)
    version = columns.ChoiceFieldColumn()
    summary = tables.Column(verbose_name='Summary', orderable=False, empty_values=())
    profile_count = tables.Column(verbose_name='Profiles', accessor='profiles__count', orderable=False,
                                  empty_values=())
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:snmpcredential_list')

    class Meta(NetBoxTable.Meta):
        model = SnmpCredential
        fields = ('pk', 'id', 'name', 'version', 'summary', 'security_name', 'security_level', 'port', 'timeout',
                  'retries', 'profile_count', 'description', 'tags', 'created', 'last_updated')
        default_columns = ('name', 'version', 'summary', 'profile_count', 'description')

    def render_summary(self, record):
        return record.summary

    def render_profile_count(self, record):
        return record.profiles.count()


class MonitorProfileTable(NetBoxTable):
    name = tables.Column(linkify=True)
    enabled = columns.BooleanColumn(verbose_name='Enabled')
    auto_enroll = columns.BooleanColumn(verbose_name='Auto-enroll')
    object_kind = columns.ChoiceFieldColumn(verbose_name='Object type')
    method = columns.ChoiceFieldColumn(verbose_name='Method')
    credential = tables.Column(linkify=True, verbose_name='SNMP credential')
    ssh_credential = tables.Column(linkify=True, verbose_name='SSH credential')
    sites = columns.ManyToManyColumn(linkify_item=True)
    roles = columns.ManyToManyColumn(linkify_item=True)
    platforms = columns.ManyToManyColumn(linkify_item=True)
    match_tags = columns.ManyToManyColumn(linkify_item=True, verbose_name='Tags')
    templates = columns.ManyToManyColumn(linkify_item=True, verbose_name='Template')
    zabbix_sync = columns.BooleanColumn(verbose_name='Zabbix')
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:monitorprofile_list')

    class Meta(NetBoxTable.Meta):
        model = MonitorProfile
        fields = ('pk', 'id', 'weight', 'name', 'enabled', 'auto_enroll', 'object_kind', 'sites', 'roles',
                  'platforms', 'match_tags', 'method', 'address_source', 'tcp_ports', 'credential', 'ssh_credential',
                  'templates', 'zabbix_sync', 'description', 'tags', 'created', 'last_updated')
        default_columns = ('weight', 'name', 'enabled', 'auto_enroll', 'object_kind', 'sites', 'roles', 'platforms',
                           'match_tags', 'method', 'credential', 'ssh_credential', 'zabbix_sync')


class SshCredentialTable(NetBoxTable):
    name = tables.Column(linkify=True)
    auth_type = columns.ChoiceFieldColumn(verbose_name='Authentication')
    summary = tables.Column(verbose_name='Summary', orderable=False, empty_values=())
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:sshcredential_list')

    class Meta(NetBoxTable.Meta):
        model = SshCredential
        fields = ('pk', 'id', 'name', 'username', 'auth_type', 'key_file', 'port', 'timeout', 'summary',
                  'description', 'tags', 'created', 'last_updated')
        default_columns = ('name', 'username', 'auth_type', 'summary', 'description')

    def render_summary(self, record):
        return record.summary


class SshHostKeyTable(NetBoxTable):
    address = tables.Column(linkify=True)
    mismatch = tables.TemplateColumn(
        template_code='{% if value %}<span class="badge text-bg-red" title="Rejected key">{{ value }}</span>{% endif %}',
        verbose_name='Rejected key')
    last_seen = columns.DateTimeColumn()
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:sshhostkey_list')

    class Meta(NetBoxTable.Meta):
        model = SshHostKey
        fields = ('pk', 'id', 'address', 'port', 'key_type', 'fingerprint', 'last_seen', 'mismatch', 'comments',
                  'tags', 'created', 'last_updated')
        default_columns = ('address', 'port', 'key_type', 'fingerprint', 'last_seen', 'mismatch', 'created')


class TagJobTable(NetBoxTable):
    # badge tag giống NetBox gốc: chữ đen/trắng tự chọn theo độ sáng của màu tag (fgcolor)
    tag = columns.TemplateColumn(
        template_code='{% load helpers %}<a href="{{ record.get_absolute_url }}" class="text-decoration-none">'
                      '<span class="badge" style="color: {{ record.tag.color|fgcolor }}; background-color: '
                      '#{{ record.tag.color }}">{{ record.tag }}</span></a>',
        verbose_name='Tag', order_by=('tag__name',))
    job_type = columns.TemplateColumn(
        template_code='<span class="badge bg-{{ record.get_job_type_color }}-lt">'
                      '<i class="mdi {{ record.job_info.icon }}"></i> {{ record.get_job_type_display }}</span>',
        verbose_name='Job', order_by=('job_type',))
    enabled = columns.BooleanColumn()
    object_kind = tables.Column(verbose_name='Applies to')
    settings = tables.Column(accessor='settings_summary', verbose_name='Settings', orderable=False)
    method = tables.Column(verbose_name='Method')
    ssh_credential = tables.Column(linkify=True, verbose_name='SSH credential')
    snmp_credential = tables.Column(linkify=True, verbose_name='SNMP credential')
    maintenance_mode = tables.Column(verbose_name='Maintenance mode')
    objects = tables.Column(verbose_name='Tagged objects', orderable=False, empty_values=())
    templates = columns.ManyToManyColumn(linkify_item=True, verbose_name='Templates')
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:tagjob_list')

    class Meta(NetBoxTable.Meta):
        model = TagJob
        fields = ('pk', 'id', 'tag', 'job_type', 'enabled', 'object_kind', 'settings', 'method', 'ssh_credential',
                  'snmp_credential', 'tcp_ports', 'templates', 'interval', 'maintenance_mode', 'objects',
                  'description', 'tags', 'created', 'last_updated')
        default_columns = ('tag', 'job_type', 'enabled', 'object_kind', 'settings', 'objects', 'description')

    # cột chỉ có nghĩa với một loại job -> để trống ở loại khác (không hiện giá trị mặc định gây hiểu nhầm)
    def render_method(self, record, value):
        return value if record.job_type == 'monitor' else '—'

    def render_tcp_ports(self, record, value):
        return value if record.job_type == 'monitor' and record.method == 'tcp' else '—'

    def render_interval(self, record, value):
        return f'{value} min' if record.job_type == 'inventory' else '—'

    def render_maintenance_mode(self, record, value):
        return value if record.job_type == 'maintenance' else '—'

    def render_objects(self, record):
        from django.utils.html import format_html
        from django.utils.safestring import mark_safe
        from dcim.models import Device
        from virtualization.models import VirtualMachine
        slug = record.tag.slug
        nd = Device.objects.filter(tags__slug=slug).count()
        nv = VirtualMachine.objects.filter(tags__slug=slug).count()
        if not nd and not nv:
            return mark_safe('<span class="text-secondary">none</span>')
        return format_html('<a href="/dcim/devices/?tag={}" class="badge bg-blue-lt">{} Device</a> '
                           '<a href="/virtualization/virtual-machines/?tag={}" class="badge bg-purple-lt">{} VM</a>',
                           slug, nd, slug, nv)


class NetworkMapTable(NetBoxTable):
    name = tables.Column(linkify=True)
    site = tables.Column(linkify=True)
    current_revision = tables.Column(linkify=True, verbose_name='Current revision')
    file_format = tables.Column(accessor='current_revision__file_format', verbose_name='Format')
    devices = tables.Column(verbose_name='Devices', orderable=False, empty_values=())
    revisions = tables.Column(accessor='revision_count', verbose_name='Revisions')
    applied = columns.DateTimeColumn(accessor='current_revision__applied', verbose_name='Last applied')
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:networkmap_list')

    class Meta(NetBoxTable.Meta):
        model = NetworkMap
        fields = ('pk', 'id', 'name', 'site', 'description', 'current_revision', 'file_format', 'devices',
                  'revisions', 'applied', 'comments', 'tags', 'created', 'last_updated')
        default_columns = ('name', 'site', 'current_revision', 'file_format', 'devices', 'revisions', 'applied',
                           'description')

    def render_devices(self, record):
        from django.utils.html import format_html
        from dcim.models import Device
        return format_html('<a href="/dcim/devices/?site_id={}">{}</a>', record.site_id,
                           Device.objects.filter(site_id=record.site_id).count())


class NetworkMapRevisionTable(NetBoxTable):
    number = tables.Column(linkify=True, verbose_name='Revision')
    map = tables.Column(linkify=True, verbose_name='Network map')
    status = columns.ChoiceFieldColumn()
    kind = columns.ChoiceFieldColumn(verbose_name='Type')
    current = columns.BooleanColumn(accessor='is_current', verbose_name='Current', orderable=False)
    file_name = tables.Column(verbose_name='File')
    file_format = tables.Column(verbose_name='Format')
    nodes = tables.Column(accessor='node_count', verbose_name='Nodes', orderable=False)
    links = tables.Column(accessor='link_count', verbose_name='Links', orderable=False)
    changes = tables.Column(verbose_name='Changes', orderable=False, empty_values=())
    user = tables.Column(verbose_name='By')
    applied = columns.DateTimeColumn()
    actions = columns.ActionsColumn(actions=(), extra_buttons="""
{% if record.status == 'applied' %}
  <a href="{% url 'plugins:netbox_monitor:networkmaprevision_download' pk=record.pk %}" class="btn btn-sm btn-primary" title="Download file"><i class="mdi mdi-download"></i></a>
  {% if not record.is_current and perms.netbox_monitor.change_networkmap %}
  <a href="{% url 'plugins:netbox_monitor:networkmaprevision_rollback' pk=record.pk %}" class="btn btn-sm btn-warning" title="Roll back to this revision"><i class="mdi mdi-restore"></i></a>
  {% endif %}
{% endif %}""")

    class Meta(NetBoxTable.Meta):
        model = NetworkMapRevision
        fields = ('pk', 'id', 'number', 'map', 'status', 'kind', 'current', 'file_name', 'file_format', 'nodes',
                  'links', 'changes', 'comment', 'user', 'applied', 'created', 'actions')
        default_columns = ('number', 'kind', 'current', 'file_name', 'file_format', 'nodes', 'links', 'changes',
                           'comment', 'user', 'applied', 'actions')

    def render_number(self, record, value):
        from django.utils.html import format_html
        return format_html('<a href="{}">#{}</a>', record.get_absolute_url(), value)

    def render_changes(self, record):
        from django.utils.html import format_html_join
        c = (record.result or {}).get('counts') or {}
        bits = [('green', '+', sum(v for k, v in c.items() if k.endswith('_created'))),
                ('blue', '~', sum(v for k, v in c.items() if k.endswith('_updated'))),
                ('red', '−', sum(v for k, v in c.items() if k.endswith('_deleted')))]
        return format_html_join(' ', '<span class="badge text-bg-{}">{}{}</span>', [b for b in bits if b[2]]) or '—'

# =====================================================================================================
#  Inventory sync
# =====================================================================================================
STATUS_DOT = ('<span class="badge bg-{{ record.get_%s_color }}-lt"><span class="status-dot status-{{ record.get_%s_color }} '
              'me-1"></span>{{ %s }}</span>')


class InventorySourceTable(NetBoxTable):
    name = tables.Column(linkify=True)
    kind = columns.TemplateColumn(
        template_code='<i class="mdi {{ record.icon }} text-secondary"></i> {{ record.get_kind_display }}',
        verbose_name='Type', order_by=('kind',))
    enabled = columns.BooleanColumn()
    site = tables.Column(linkify=True, verbose_name='Site for new objects')
    last_status = columns.TemplateColumn(
        template_code=STATUS_DOT % ('last_status', 'last_status', 'record.last_status_label'),
        verbose_name='Last status', order_by=('last_status',))
    last_run_at = columns.DateTimeColumn(verbose_name='Last collected')
    counts = tables.Column(accessor='counts_summary', verbose_name='Found', orderable=False)
    last_message = tables.Column(verbose_name='Message')
    tags = columns.TagColumn(url_name='plugins:netbox_monitor:inventorysource_list')

    class Meta(NetBoxTable.Meta):
        model = InventorySource
        fields = ('pk', 'id', 'name', 'kind', 'address', 'port', 'enabled', 'username', 'password_secret', 'site',
                  'verify_tls', 'last_status', 'last_run_at', 'counts', 'last_message', 'description', 'tags',
                  'created', 'last_updated')
        default_columns = ('name', 'kind', 'address', 'enabled', 'site', 'last_status', 'last_run_at', 'counts')


class InventoryRunTable(NetBoxTable):
    id = tables.Column(linkify=True, verbose_name='Run')
    status = columns.TemplateColumn(template_code=STATUS_DOT % ('status', 'status', 'record.get_status_display'),
                                    verbose_name='Status', order_by=('status',))
    mode = columns.TemplateColumn(
        template_code='<span class="badge bg-{{ record.get_mode_color }}-lt">{{ record.get_mode_display }}</span>',
        verbose_name='Mode', order_by=('mode',))
    trigger = tables.Column(verbose_name='Trigger')
    requested_by = tables.Column(verbose_name='By')
    scope = tables.Column(accessor='sources_label', verbose_name='Sources', orderable=False)
    created = columns.DateTimeColumn(verbose_name='Requested')
    started = columns.DateTimeColumn()
    duration = tables.Column(verbose_name='Duration', orderable=False)
    result = tables.Column(accessor='counts_summary', verbose_name='Result', orderable=False)
    message = tables.Column(verbose_name='Message')
    actions = columns.ActionsColumn(actions=('delete',))

    class Meta(NetBoxTable.Meta):
        model = InventoryRun
        fields = ('pk', 'id', 'status', 'mode', 'trigger', 'requested_by', 'scope', 'created', 'started', 'finished',
                  'duration', 'result', 'writes', 'touched', 'message', 'actions')
        default_columns = ('id', 'status', 'mode', 'trigger', 'requested_by', 'scope', 'created', 'duration',
                           'result', 'message', 'actions')

    def render_id(self, value):
        return f'#{value}'


class InventoryChangeTable(tables.Table):
    """Bảng thay đổi (không phải NetBoxModel: không có trang chi tiết / changelog riêng)."""
    pk = columns.ToggleColumn(visible=True)
    status = columns.TemplateColumn(template_code=STATUS_DOT % ('status', 'status', 'record.get_status_display'),
                                    verbose_name='Status')
    kind = tables.Column(accessor='kind_label', verbose_name='Type', order_by=('kind',))
    summary = tables.Column(verbose_name='Change')
    run = columns.TemplateColumn(template_code='<a href="{{ record.run.get_absolute_url }}">#{{ record.run_id }}</a>',
                                 verbose_name='Run', order_by=('run',))
    error = tables.Column(verbose_name='Error')

    class Meta:
        model = InventoryChange
        fields = ('pk', 'status', 'kind', 'summary', 'error', 'run')
        attrs = {'class': 'table table-hover object-list'}
        empty_text = 'Nothing here.'


class InventoryDecisionTable(tables.Table):
    pk = columns.ToggleColumn(visible=True)
    decision = columns.TemplateColumn(
        template_code='{% if record.decision == "approved" %}<span class="badge bg-green-lt">Approved</span>'
                      '{% else %}<span class="badge bg-secondary-lt">Rejected</span>{% endif %}',
        verbose_name='Decision')
    kind = tables.Column(verbose_name='Type')
    summary = tables.Column(verbose_name='Change')
    user = tables.Column(verbose_name='By')
    created = columns.DateTimeColumn(verbose_name='Decided')
    consumed_run = columns.TemplateColumn(
        template_code='{% if record.consumed_run_id %}<a href="{{ record.consumed_run.get_absolute_url }}">'
                      'Applied in #{{ record.consumed_run_id }}</a>{% elif record.decision == "approved" %}'
                      '<span class="text-secondary">Waiting for next apply run</span>{% else %}—{% endif %}',
        verbose_name='State')

    class Meta:
        model = InventoryDecision
        fields = ('pk', 'decision', 'kind', 'summary', 'user', 'created', 'consumed_run')
        attrs = {'class': 'table table-hover object-list'}
        empty_text = 'No decisions yet.'