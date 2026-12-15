# Panel cho trang chi tiết (layout khai báo của NetBox 4.7)
from netbox.ui import attrs, panels


class MonitorTemplatePanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    description = attrs.TextAttr('description', label='Description')
    apply_to_all = attrs.BooleanAttr('apply_to_all', label='Apply to all hosts')


class MonitorTemplateMatchPanel(panels.ObjectAttributesPanel):
    platforms = attrs.RelatedObjectListAttr('platforms', linkify=True, label='Platform')
    roles = attrs.RelatedObjectListAttr('roles', linkify=True, label='Role')
    match_tags = attrs.RelatedObjectListAttr('match_tags', linkify=True, label='Host tags')
    devices = attrs.RelatedObjectListAttr('devices', linkify=True, label='Device', max_items=20)
    virtual_machines = attrs.RelatedObjectListAttr('virtual_machines', linkify=True, label='Virtual machine',
                                                   max_items=20)


class TriggerPanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    severity = attrs.ChoiceAttr('severity', label='Severity')
    enabled = attrs.BooleanAttr('enabled', label='Enabled')
    expression = attrs.TextAttr('expression', label='Expression')
    recovery_threshold = attrs.NumericAttr('recovery_threshold', label='Recovery threshold')
    template = attrs.RelatedObjectAttr('template', linkify=True, label='Template')
    device = attrs.RelatedObjectAttr('device', linkify=True, label='Device')
    virtual_machine = attrs.RelatedObjectAttr('virtual_machine', linkify=True, label='Virtual machine')
    description = attrs.TextAttr('description', label='Description')


class MaintenancePanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    description = attrs.TextAttr('description', label='Description')
    mode = attrs.ChoiceAttr('mode', label='Mode')
    start = attrs.DateTimeAttr('start', label='Start time', spec='minutes')
    end = attrs.DateTimeAttr('end', label='End time', spec='minutes')
    is_active = attrs.BooleanAttr('is_active', label='Active')


class MaintenanceScopePanel(panels.ObjectAttributesPanel):
    devices = attrs.RelatedObjectListAttr('devices', linkify=True, label='Device')
    virtual_machines = attrs.RelatedObjectListAttr('virtual_machines', linkify=True, label='Virtual machine')
    sites = attrs.RelatedObjectListAttr('sites', linkify=True, label='Site')
    clusters = attrs.RelatedObjectListAttr('clusters', linkify=True, label='Cluster')


class ActionPanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    enabled = attrs.BooleanAttr('enabled', label='Enabled')
    min_severity = attrs.ChoiceAttr('min_severity', label='Minimum severity')
    notify_recovery = attrs.BooleanAttr('notify_recovery', label='Notify on recovery')
    repeat_minutes = attrs.NumericAttr('repeat_minutes', label='Repeat interval (min)')
    contact_role = attrs.RelatedObjectAttr('contact_role', linkify=True, label='Contact role')
    emails = attrs.TextAttr('emails', label='Additional emails')
    description = attrs.TextAttr('description', label='Description')


class ProblemPanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Problem')
    severity = attrs.ChoiceAttr('severity', label='Severity')
    status = attrs.TextAttr('status_label', label='Status')
    host = attrs.GenericForeignKeyAttr('object', linkify=True, label='Host')
    item_key = attrs.TextAttr('item_key', label='Item key')
    opdata = attrs.TextAttr('opdata', label='Operational data')
    value = attrs.NumericAttr('value', label='Trigger value')
    last_value = attrs.NumericAttr('last_value', label='Last value')
    started = attrs.DateTimeAttr('started', label='Start time')
    resolved = attrs.DateTimeAttr('resolved', label='Recovery time')
    duration = attrs.TextAttr('duration_display', label='Duration')
    trigger = attrs.RelatedObjectAttr('trigger', linkify=True, label='Trigger')
    in_maintenance = attrs.BooleanAttr('in_maintenance', label='In maintenance')
    notified_at = attrs.DateTimeAttr('notified_at', label='Last notified')


class ProblemAckPanel(panels.ObjectAttributesPanel):
    acknowledged = attrs.BooleanAttr('acknowledged', label='Acknowledged')
    ack_user = attrs.RelatedObjectAttr('ack_user', label='Acknowledged by')
    ack_time = attrs.DateTimeAttr('ack_time', label='Acknowledged at')
    ack_comment = attrs.TextAttr('ack_comment', label='Message')


class SnmpCredentialPanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    version = attrs.ChoiceAttr('version', label='Version')
    summary = attrs.TextAttr('summary', label='Summary')
    security_name = attrs.TextAttr('security_name', label='v3 user')
    security_level = attrs.ChoiceAttr('security_level', label='v3 security level')
    auth_protocol = attrs.ChoiceAttr('auth_protocol', label='v3 auth protocol')
    priv_protocol = attrs.ChoiceAttr('priv_protocol', label='v3 privacy protocol')
    port = attrs.NumericAttr('port', label='UDP port')
    timeout = attrs.NumericAttr('timeout', label='Timeout (s)')
    retries = attrs.NumericAttr('retries', label='Retries')
    description = attrs.TextAttr('description', label='Description')


class MonitorProfilePanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    enabled = attrs.BooleanAttr('enabled', label='Enabled')
    weight = attrs.NumericAttr('weight', label='Weight')
    auto_enroll = attrs.BooleanAttr('auto_enroll', label='Auto-enroll')
    method = attrs.ChoiceAttr('method', label='Method')
    address_source = attrs.ChoiceAttr('address_source', label='Address source')
    tcp_ports = attrs.TextAttr('tcp_ports', label='TCP ports')
    credential = attrs.RelatedObjectAttr('credential', linkify=True, label='SNMP credential')
    ssh_credential = attrs.RelatedObjectAttr('ssh_credential', linkify=True, label='SSH credential')
    templates = attrs.RelatedObjectListAttr('templates', linkify=True, label='Additional templates')
    zabbix_sync = attrs.BooleanAttr('zabbix_sync', label='Sync to Zabbix')
    description = attrs.TextAttr('description', label='Description')


class SshCredentialPanel(panels.ObjectAttributesPanel):
    """Không có thuộc tính bí mật nào: chỉ hiện "set / EMPTY" qua summary."""
    name = attrs.TextAttr('name', label='Name')
    username = attrs.TextAttr('username', label='Username')
    auth_type = attrs.ChoiceAttr('auth_type', label='Authentication')
    key_file = attrs.TextAttr('key_file', label='Key file')
    summary = attrs.TextAttr('summary', label='Summary')
    port = attrs.NumericAttr('port', label='SSH port')
    timeout = attrs.NumericAttr('timeout', label='Timeout (s)')
    description = attrs.TextAttr('description', label='Description')

    def get_context(self, context):
        ctx = super().get_context(context)
        obj = ctx.get('object')
        if obj is not None and obj.auth_type != 'key_file':          # chỉ hiện "Key file" khi dùng file khoá
            ctx['attrs'] = [a for a in ctx['attrs'] if a['label'] != 'Key file']
        return ctx


class SshHostKeyPanel(panels.ObjectAttributesPanel):
    address = attrs.TextAttr('address', label='Address')
    port = attrs.NumericAttr('port', label='Port')
    key_type = attrs.TextAttr('key_type', label='Key type')
    fingerprint = attrs.TextAttr('fingerprint', label='Fingerprint')
    last_seen = attrs.DateTimeAttr('last_seen', label='Last seen')
    mismatch = attrs.TextAttr('mismatch', label='Rejected key')


class TagJobPanel(panels.ObjectAttributesPanel):
    tag = attrs.TemplatedAttr('tag', label='Tag', template_name='netbox_monitor/attrs/tagjob_tag.html')
    job_type = attrs.TemplatedAttr('job_type', label='Job', template_name='netbox_monitor/attrs/tagjob_type.html')
    enabled = attrs.BooleanAttr('enabled', label='Enabled')
    object_kind = attrs.ChoiceAttr('object_kind', label='Applies to')
    description = attrs.TextAttr('description', label='Description')


class _JobTypePanel(panels.ObjectAttributesPanel):
    """Chỉ hiện panel đúng loại job (giống NetBox: không hiện nhóm thuộc tính không áp dụng)."""
    job_type = None

    def should_render(self, context):
        obj = context.get('object')
        return obj is None or obj.job_type == self.job_type


class TagJobMonitorPanel(_JobTypePanel):
    job_type = 'monitor'
    method = attrs.ChoiceAttr('method', label='Method')
    ssh_credential = attrs.RelatedObjectAttr('ssh_credential', linkify=True, label='SSH credential')
    snmp_credential = attrs.RelatedObjectAttr('snmp_credential', linkify=True, label='SNMP credential')
    address_source = attrs.ChoiceAttr('address_source', label='Address source')
    tcp_ports = attrs.TextAttr('tcp_ports', label='TCP ports')
    templates = attrs.RelatedObjectListAttr('templates', linkify=True, label='Additional templates')


class TagJobInventoryPanel(_JobTypePanel):
    job_type = 'inventory'
    ssh_credential = attrs.RelatedObjectAttr('ssh_credential', linkify=True, label='SSH credential')
    interval = attrs.NumericAttr('interval', label='Interval (min)')
    update_platform = attrs.BooleanAttr('update_platform', label='Platform (OS)')
    update_resources = attrs.BooleanAttr('update_resources', label='vCPU / memory / disk')
    update_interfaces = attrs.BooleanAttr('update_interfaces', label='Interfaces + MAC')
    update_ips = attrs.BooleanAttr('update_ips', label='IP addresses')
    update_serial = attrs.BooleanAttr('update_serial', label='Serial number')


class TagJobMaintenancePanel(_JobTypePanel):
    job_type = 'maintenance'
    maintenance_mode = attrs.ChoiceAttr('maintenance_mode', label='Maintenance mode')


class NetworkMapPanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    site = attrs.RelatedObjectAttr('site', linkify=True, label='Site')
    description = attrs.TextAttr('description', label='Description')
    current_revision = attrs.RelatedObjectAttr('current_revision', linkify=True, label='Current revision')
    file_format = attrs.TextAttr('current_revision.file_format', label='Source format')
    file_name = attrs.TextAttr('current_revision.file_name', label='Source file')
    applied = attrs.DateTimeAttr('current_revision.applied', label='Last applied', spec='minutes')
    applied_by = attrs.TextAttr('current_revision.user', label='Applied by')


class NetworkMapRevisionPanel(panels.ObjectAttributesPanel):
    map = attrs.RelatedObjectAttr('map', linkify=True, label='Network map')
    number = attrs.NumericAttr('number', label='Revision')
    status = attrs.ChoiceAttr('status', label='Status')
    kind = attrs.ChoiceAttr('kind', label='Type')
    is_current = attrs.BooleanAttr('is_current', label='Current')
    rollback_of = attrs.RelatedObjectAttr('rollback_of', linkify=True, label='Restores revision')
    comment = attrs.TextAttr('comment', label='Comment')
    user = attrs.TextAttr('user', label='By')
    applied = attrs.DateTimeAttr('applied', label='Applied', spec='minutes')


class NetworkMapFilePanel(panels.ObjectAttributesPanel):
    file_name = attrs.TextAttr('file_name', label='File name')
    file_format = attrs.TextAttr('file_format', label='Format')
    file_size = attrs.NumericAttr('file_size', label='Size (bytes)')
    sha256 = attrs.TextAttr('sha256', label='SHA-256', style='font-monospace', copy_button=True)
    node_count = attrs.NumericAttr('node_count', label='Nodes')
    link_count = attrs.NumericAttr('link_count', label='Links')


class MonitorProfileMatchPanel(panels.ObjectAttributesPanel):
    object_kind = attrs.ChoiceAttr('object_kind', label='Object type')
    sites = attrs.RelatedObjectListAttr('sites', linkify=True, label='Site')
    roles = attrs.RelatedObjectListAttr('roles', linkify=True, label='Role')
    platforms = attrs.RelatedObjectListAttr('platforms', linkify=True, label='Platform')
    device_types = attrs.RelatedObjectListAttr('device_types', linkify=True, label='Device type')
    clusters = attrs.RelatedObjectListAttr('clusters', linkify=True, label='Cluster')
    match_tags = attrs.RelatedObjectListAttr('match_tags', linkify=True, label='Tags')
    active_only = attrs.BooleanAttr('active_only', label='Active objects only')

class InventorySourcePanel(panels.ObjectAttributesPanel):
    name = attrs.TextAttr('name', label='Name')
    kind = attrs.ChoiceAttr('kind', label='Type')
    address = attrs.TextAttr('address', label='Address / URL', copy_button=True)
    port = attrs.NumericAttr('port', label='Port')
    verify_tls = attrs.BooleanAttr('verify_tls', label='Verify TLS')
    enabled = attrs.BooleanAttr('enabled', label='Enabled')
    username = attrs.TextAttr('username', label='Read-only user')
    token_id = attrs.TextAttr('token_id', label='API token ID')
    password_secret = attrs.TextAttr('password_secret', label='Secret name', style='font-monospace')
    secret_file = attrs.TextAttr('secret_file', label='Secret file (on collector host)', style='font-monospace')
    site = attrs.RelatedObjectAttr('site', linkify=True, label='Site for new objects')
    description = attrs.TextAttr('description', label='Description')

    def get_context(self, context):
        ctx = super().get_context(context)
        obj = ctx.get('object')
        if obj is not None:
            hide = {'Read-only user'} if obj.kind == 'proxmox' else {'API token ID'}
            ctx['attrs'] = [a for a in ctx['attrs'] if a['label'] not in hide]
        return ctx


class InventorySourceStatusPanel(panels.ObjectAttributesPanel):
    last_status = attrs.TemplatedAttr('last_status', label='Status',
                                      template_name='netbox_monitor/attrs/inventory_status.html')
    last_run_at = attrs.DateTimeAttr('last_run_at', label='Last collected', spec='minutes')
    counts = attrs.TextAttr('counts_summary', label='Found')
    last_message = attrs.TextAttr('last_message', label='Message')


class InventoryRunPanel(panels.ObjectAttributesPanel):
    status = attrs.TemplatedAttr('status', label='Status', template_name='netbox_monitor/attrs/inventory_run_status.html')
    mode = attrs.ChoiceAttr('mode', label='Mode')
    trigger = attrs.ChoiceAttr('trigger', label='Trigger')
    requested_by = attrs.TextAttr('requested_by', label='Requested by')
    scope = attrs.TextAttr('sources_label', label='Sources')
    created = attrs.DateTimeAttr('created', label='Requested', spec='seconds')
    started = attrs.DateTimeAttr('started', label='Started', spec='seconds')
    finished = attrs.DateTimeAttr('finished', label='Finished', spec='seconds')
    duration = attrs.TextAttr('duration', label='Duration')
    writes = attrs.NumericAttr('writes', label='NetBox writes')
    touched = attrs.NumericAttr('touched', label='Last-seen updates only')
    message = attrs.TextAttr('message', label='Message')