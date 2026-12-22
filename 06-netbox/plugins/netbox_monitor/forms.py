from django import forms

from dcim.models import Device, DeviceRole, DeviceType, Platform, Site
from extras.models import Tag
from netbox.forms import NetBoxModelBulkEditForm, NetBoxModelFilterSetForm, NetBoxModelForm
from tenancy.models import ContactRole, Tenant
from utilities.forms.fields import (ColorField, CommentField, DynamicModelChoiceField, DynamicModelMultipleChoiceField,
                                    TagFilterField)
from utilities.forms.rendering import FieldSet
from utilities.forms.widgets import DateTimePicker
from virtualization.models import Cluster, VirtualMachine

from .choices import MaintenanceModeChoices, OperatorChoices, ProblemStatusChoices, SeverityChoices
from .models import (
    INVENTORY_POLICY, POLICY_CHOICES, Action, InventoryRun, InventorySettings, InventorySource, Maintenance,
    MonitorProfile, MonitorTemplate, NetworkMap, NetworkMapRevision, Problem, SnmpCredential, SshCredential,
    SshHostKey, TagJob, Trigger, WebCheck,
)

BLANK = [('', '---------')]


# ---------------------------------------------------------------- Template
class MonitorTemplateForm(NetBoxModelForm):
    platforms = DynamicModelMultipleChoiceField(queryset=Platform.objects.all(), required=False)
    roles = DynamicModelMultipleChoiceField(queryset=DeviceRole.objects.all(), required=False, label='Role')
    match_tags = DynamicModelMultipleChoiceField(queryset=Tag.objects.all(), required=False, label='Host tags')
    devices = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False)
    virtual_machines = DynamicModelMultipleChoiceField(queryset=VirtualMachine.objects.all(), required=False)
    web_checks = DynamicModelMultipleChoiceField(queryset=WebCheck.objects.all(), required=False)
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', 'tags', name='Template'),
        FieldSet('apply_to_all', 'platforms', 'roles', 'match_tags', 'devices', 'virtual_machines', 'web_checks',
                 name='Assignment (any condition matches)'),
    )

    class Meta:
        model = MonitorTemplate
        fields = ('name', 'description', 'apply_to_all', 'platforms', 'roles', 'match_tags', 'devices',
                  'virtual_machines', 'web_checks', 'tags', 'comments')


class MonitorTemplateFilterForm(NetBoxModelFilterSetForm):
    model = MonitorTemplate
    tag = TagFilterField(model)


# ---------------------------------------------------------------- Trigger
class TriggerForm(NetBoxModelForm):
    template = DynamicModelChoiceField(queryset=MonitorTemplate.objects.all(), required=False)
    device = DynamicModelChoiceField(queryset=Device.objects.all(), required=False)
    virtual_machine = DynamicModelChoiceField(queryset=VirtualMachine.objects.all(), required=False)
    web_check = DynamicModelChoiceField(queryset=WebCheck.objects.all(), required=False)
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', 'severity', 'enabled', 'tags', name='Trigger'),
        FieldSet('item_key', 'operator', 'threshold', 'duration', 'recovery_threshold', name='Condition'),
        FieldSet('template', 'device', 'virtual_machine', 'web_check',
                 name='Assignment (choose one; a host-level trigger overrides the template trigger with the same item key)'),
    )

    class Meta:
        model = Trigger
        fields = ('name', 'description', 'severity', 'enabled', 'item_key', 'operator', 'threshold', 'duration',
                  'recovery_threshold', 'template', 'device', 'virtual_machine', 'web_check', 'tags', 'comments')


class TriggerBulkEditForm(NetBoxModelBulkEditForm):
    model = Trigger
    severity = forms.ChoiceField(choices=BLANK + list(SeverityChoices), required=False)
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(
        choices=[('', '---------'), ('true', 'Enabled'), ('false', 'Disabled')]))
    operator = forms.ChoiceField(choices=BLANK + list(OperatorChoices), required=False)
    threshold = forms.FloatField(required=False)
    duration = forms.IntegerField(required=False, min_value=0)
    recovery_threshold = forms.FloatField(required=False)
    template = DynamicModelChoiceField(queryset=MonitorTemplate.objects.all(), required=False)

    fieldsets = (FieldSet('severity', 'enabled', 'operator', 'threshold', 'duration', 'recovery_threshold',
                          'template'),)
    nullable_fields = ('recovery_threshold', 'description')


class TriggerFilterForm(NetBoxModelFilterSetForm):
    model = Trigger
    template_id = DynamicModelMultipleChoiceField(queryset=MonitorTemplate.objects.all(), required=False,
                                                  label='Template')
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False, label='Device')
    virtual_machine_id = DynamicModelMultipleChoiceField(queryset=VirtualMachine.objects.all(), required=False,
                                                         label='Virtual machine')
    severity = forms.MultipleChoiceField(choices=SeverityChoices, required=False)
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(
        choices=[('', '---------'), ('true', 'Enabled'), ('false', 'Disabled')]))
    tag = TagFilterField(model)

    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('template_id', 'device_id', 'virtual_machine_id', 'severity', 'enabled', name='Trigger'),
    )


# ---------------------------------------------------------------- Maintenance
class MaintenanceForm(NetBoxModelForm):
    devices = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False)
    virtual_machines = DynamicModelMultipleChoiceField(queryset=VirtualMachine.objects.all(), required=False)
    sites = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False)
    clusters = DynamicModelMultipleChoiceField(queryset=Cluster.objects.all(), required=False)
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', 'mode', 'start', 'end', 'tags', name='Maintenance'),
        FieldSet('devices', 'virtual_machines', 'sites', 'clusters', name='Scope'),
    )

    class Meta:
        model = Maintenance
        fields = ('name', 'description', 'mode', 'start', 'end', 'devices', 'virtual_machines', 'sites', 'clusters',
                  'tags', 'comments')
        widgets = {'start': DateTimePicker(), 'end': DateTimePicker()}


class MaintenanceFilterForm(NetBoxModelFilterSetForm):
    model = Maintenance
    mode = forms.MultipleChoiceField(choices=MaintenanceModeChoices, required=False)
    active = forms.NullBooleanField(required=False, label='Active', widget=forms.Select(
        choices=[('', '---------'), ('true', 'Yes'), ('false', 'No')]))
    tag = TagFilterField(model)


# ---------------------------------------------------------------- Action
class ActionForm(NetBoxModelForm):
    contact_role = DynamicModelChoiceField(queryset=ContactRole.objects.all(), required=False,
                                           label='Contact role')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', 'enabled', 'tags', name='Action'),
        FieldSet('min_severity', 'notify_recovery', 'repeat_minutes', name='Notification rules'),
        FieldSet('send_email', 'contact_role', 'emails', name='Email'),
        FieldSet('telegram_chat_ids', 'webhook_url', name='Telegram / Webhook'),
    )

    class Meta:
        model = Action
        fields = ('name', 'description', 'enabled', 'min_severity', 'notify_recovery', 'repeat_minutes',
                  'send_email', 'contact_role', 'emails', 'telegram_chat_ids', 'webhook_url', 'tags', 'comments')


class ActionFilterForm(NetBoxModelFilterSetForm):
    model = Action
    tag = TagFilterField(model)


# ---------------------------------------------------------------- Problem
class ProblemFilterForm(NetBoxModelFilterSetForm):
    model = Problem
    status = forms.ChoiceField(choices=BLANK + list(ProblemStatusChoices), required=False, label='Status')
    severity = forms.MultipleChoiceField(choices=SeverityChoices, required=False, label='Severity')
    acknowledged = forms.NullBooleanField(required=False, label='Acknowledged', widget=forms.Select(
        choices=[('', '---------'), ('true', 'Yes'), ('false', 'No')]))
    in_maintenance = forms.NullBooleanField(required=False, label='In maintenance', widget=forms.Select(
        choices=[('', '---------'), ('true', 'Yes'), ('false', 'No')]))
    source = forms.ChoiceField(choices=BLANK + [('netbox', 'NetBox'), ('zabbix', 'Zabbix')], required=False,
                               label='Source')
    device_id = DynamicModelChoiceField(queryset=Device.objects.all(), required=False, label='Device')
    virtual_machine_id = DynamicModelChoiceField(queryset=VirtualMachine.objects.all(), required=False,
                                                 label='Virtual machine')
    started_after = forms.DateTimeField(required=False, label='Started after', widget=DateTimePicker())
    started_before = forms.DateTimeField(required=False, label='Started before', widget=DateTimePicker())
    tag = TagFilterField(model)

    fieldsets = (
        FieldSet('q', 'filter_id', 'tag'),
        FieldSet('status', 'severity', 'acknowledged', 'in_maintenance', 'source', name='Problem'),
        FieldSet('device_id', 'virtual_machine_id', 'started_after', 'started_before', name='Host / time'),
    )


class AcknowledgeForm(forms.Form):
    comment = forms.CharField(label='Message', required=False, widget=forms.Textarea(attrs={'rows': 2}))
    close = forms.BooleanField(label='Close problem manually', required=False)


# ---------------------------------------------------------------- Web check
class WebCheckForm(NetBoxModelForm):
    device = DynamicModelChoiceField(queryset=Device.objects.all(), required=False)
    virtual_machine = DynamicModelChoiceField(queryset=VirtualMachine.objects.all(), required=False)
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'url', 'description', 'enabled', 'tags', name='Web check'),
        FieldSet('method', 'expected_codes', 'match_text', 'timeout', 'verify_ssl', 'follow_redirects',
                 name='Check'),
        FieldSet('device', 'virtual_machine', name='Host (maintenance / contacts)'),
    )

    class Meta:
        model = WebCheck
        fields = ('name', 'url', 'description', 'enabled', 'method', 'expected_codes', 'match_text', 'timeout',
                  'verify_ssl', 'follow_redirects', 'device', 'virtual_machine', 'tags', 'comments')


class WebCheckFilterForm(NetBoxModelFilterSetForm):
    model = WebCheck
    status = forms.MultipleChoiceField(choices=(('ok', 'OK'), ('warning', 'Warning'), ('down', 'Down'),
                                                ('unknown', 'Unknown')), required=False, label='Status')
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(
        choices=[('', '---------'), ('true', 'Enabled'), ('false', 'Disabled')]))
    tag = TagFilterField(model)

# ---------------------------------------------------------------- SNMP credential / Hồ sơ giám sát
class SnmpCredentialForm(NetBoxModelForm):
    """Mật khẩu / community không hiện lại khi sửa; để trống = giữ giá trị cũ."""
    SECRETS = ('community', 'auth_password', 'priv_password')
    community = forms.CharField(required=False, widget=forms.PasswordInput(render_value=False),
                                help_text='SNMP v2c. Để trống khi sửa = giữ nguyên')
    auth_password = forms.CharField(required=False, widget=forms.PasswordInput(render_value=False),
                                    label='v3 auth password', help_text='Tối thiểu 8 ký tự. Để trống = giữ nguyên')
    priv_password = forms.CharField(required=False, widget=forms.PasswordInput(render_value=False),
                                    label='v3 privacy password', help_text='Tối thiểu 8 ký tự. Để trống = giữ nguyên')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', 'version', 'tags', name='Credential'),
        FieldSet('community', name='SNMP v2c'),
        FieldSet('security_name', 'security_level', 'auth_protocol', 'auth_password', 'priv_protocol',
                 'priv_password', name='SNMP v3 (USM)'),
        FieldSet('port', 'timeout', 'retries', name='Connection'),
    )

    class Meta:
        model = SnmpCredential
        fields = ('name', 'description', 'version', 'community', 'security_name', 'security_level', 'auth_protocol',
                  'auth_password', 'priv_protocol', 'priv_password', 'port', 'timeout', 'retries', 'tags', 'comments')

    def clean(self):
        super().clean()
        data = self.cleaned_data
        if self.instance.pk:
            old = type(self.instance).objects.get(pk=self.instance.pk)
            for f in self.SECRETS:
                if not data.get(f):
                    data[f] = getattr(old, f)
                    setattr(self.instance, f, getattr(old, f))
        return data


class SnmpCredentialFilterForm(NetBoxModelFilterSetForm):
    model = SnmpCredential
    version = forms.MultipleChoiceField(choices=SnmpCredential.VERSIONS, required=False)
    tag = TagFilterField(model)


class MonitorProfileForm(NetBoxModelForm):
    sites = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False)
    roles = DynamicModelMultipleChoiceField(queryset=DeviceRole.objects.all(), required=False, label='Role')
    platforms = DynamicModelMultipleChoiceField(queryset=Platform.objects.all(), required=False)
    device_types = DynamicModelMultipleChoiceField(queryset=DeviceType.objects.all(), required=False,
                                                   label='Device type')
    clusters = DynamicModelMultipleChoiceField(queryset=Cluster.objects.all(), required=False)
    match_tags = DynamicModelMultipleChoiceField(queryset=Tag.objects.all(), required=False, label='Tags')
    credential = DynamicModelChoiceField(queryset=SnmpCredential.objects.all(), required=False,
                                         label='SNMP credential',
                                         help_text='Bỏ trống = community mặc định MON_SNMP_COMMUNITY')
    ssh_credential = DynamicModelChoiceField(queryset=SshCredential.objects.all(), required=False,
                                             label='SSH credential', help_text='Bắt buộc khi phương thức = SSH')
    templates = DynamicModelMultipleChoiceField(queryset=MonitorTemplate.objects.all(), required=False,
                                                label='Additional templates')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', 'enabled', 'weight', 'auto_enroll', 'tags', name='Profile'),
        FieldSet('object_kind', 'sites', 'roles', 'platforms', 'device_types', 'clusters', 'match_tags',
                 'active_only', name='Match criteria (empty = any; all must match)'),
        FieldSet('method', 'address_source', 'tcp_ports', 'credential', 'ssh_credential', name='Monitoring method'),
        FieldSet('templates', 'zabbix_sync', name='Trigger / Zabbix'),
    )

    class Meta:
        model = MonitorProfile
        fields = ('name', 'description', 'enabled', 'weight', 'auto_enroll', 'object_kind', 'sites', 'roles',
                  'platforms', 'device_types', 'clusters', 'match_tags', 'active_only', 'method', 'address_source',
                  'tcp_ports', 'credential', 'ssh_credential', 'templates', 'zabbix_sync', 'tags', 'comments')

    def clean(self):
        super().clean()
        if self.cleaned_data.get('method') == 'ssh' and not self.cleaned_data.get('ssh_credential'):
            raise forms.ValidationError({'ssh_credential': 'Method SSH needs an SSH credential.'})
        return self.cleaned_data


class MonitorProfileFilterForm(NetBoxModelFilterSetForm):
    model = MonitorProfile
    method = forms.MultipleChoiceField(choices=MonitorProfile.METHODS, required=False, label='Method')
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(
        choices=[('', '---------'), ('true', 'Enabled'), ('false', 'Disabled')]))
    auto_enroll = forms.NullBooleanField(required=False, label='Auto-enroll', widget=forms.Select(
        choices=[('', '---------'), ('true', 'Yes'), ('false', 'No')]))
    tag = TagFilterField(model)


# ---------------------------------------------------------------- SSH credential / host key
class SshCredentialForm(NetBoxModelForm):
    """Mật khẩu / private key / passphrase: chỉ ghi, không bao giờ hiện lại; để trống khi sửa = giữ nguyên.
    Lưu trong DB đã mã hoá (MON_CRED_KEY). Cách an toàn nhất: auth = key file (khoá nằm trên máy chủ)."""
    password = forms.CharField(required=False, widget=forms.PasswordInput(render_value=False),
                               help_text='Chỉ khi authentication = Password. Để trống khi sửa = giữ nguyên')
    private_key = forms.CharField(required=False, widget=forms.Textarea(attrs={'rows': 4, 'autocomplete': 'off',
                                                                            'placeholder': '-----BEGIN OPENSSH PRIVATE KEY-----'}),
                                  help_text='Chỉ khi authentication = Private key. Không hiện lại sau khi lưu')
    passphrase = forms.CharField(required=False, widget=forms.PasswordInput(render_value=False),
                                 label='Key passphrase', help_text='Nếu private key có passphrase')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'description', 'username', 'auth_type', 'tags', name='SSH credential'),
        FieldSet('key_file', name='Key file on the NetBox server (recommended)'),
        FieldSet('private_key', 'passphrase', 'password', name='Secret stored encrypted in the database'),
        FieldSet('port', 'timeout', name='Connection'),
    )

    class Meta:
        model = SshCredential
        fields = ('name', 'description', 'username', 'auth_type', 'key_file', 'private_key', 'passphrase', 'password',
                  'port', 'timeout', 'tags', 'comments')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for f in SshCredential.SECRET_FIELDS:             # không đưa bản mã hoá ra trình duyệt
            self.initial[f] = ''
            if self.instance.pk and getattr(self.instance, f):
                self.fields[f].help_text = 'Đã đặt (ẩn). ' + self.fields[f].help_text

    def clean(self):
        super().clean()
        data = self.cleaned_data
        if self.instance.pk:
            old = SshCredential.objects.get(pk=self.instance.pk)
            for f in SshCredential.SECRET_FIELDS:
                if not data.get(f):
                    data[f] = getattr(old, f)
                    setattr(self.instance, f, getattr(old, f))
        key = (data.get('private_key') or '').strip()
        if key and not key.startswith('enc1:') and 'PRIVATE KEY' not in key:
            raise forms.ValidationError({'private_key': 'Not a private key (expected -----BEGIN ... PRIVATE KEY-----).'})
        return data


class SshCredentialFilterForm(NetBoxModelFilterSetForm):
    model = SshCredential
    auth_type = forms.MultipleChoiceField(choices=SshCredential.AUTH, required=False, label='Authentication')
    tag = TagFilterField(model)


class SshHostKeyForm(NetBoxModelForm):
    """Khai trước host key (an toàn hơn trust-on-first-use): dán dòng trong /etc/ssh/ssh_host_ed25519_key.pub."""
    public_key = forms.CharField(widget=forms.Textarea(attrs={'rows': 3}), label='Public key',
                                 help_text='vd. "ssh-ed25519 AAAAC3Nza..." (nội dung file .pub của máy đích)')
    comments = CommentField()

    fieldsets = (FieldSet('address', 'port', 'public_key', 'tags', name='SSH host key'),)

    class Meta:
        model = SshHostKey
        fields = ('address', 'port', 'public_key', 'tags', 'comments')

    def clean(self):
        import base64
        import hashlib
        super().clean()
        parts = (self.cleaned_data.get('public_key') or '').split()
        if len(parts) == 1 and self.instance.pk:
            parts = [self.instance.key_type, parts[0]]
        if len(parts) < 2:
            raise forms.ValidationError({'public_key': 'Expected "<type> <base64>" (content of the .pub file).'})
        try:
            raw = base64.b64decode(parts[1], validate=True)
        except ValueError:
            raise forms.ValidationError({'public_key': 'Invalid base64 key.'})
        self.instance.key_type = parts[0]
        self.cleaned_data['public_key'] = self.instance.public_key = parts[1]
        self.instance.fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        return self.cleaned_data


class SshHostKeyFilterForm(NetBoxModelFilterSetForm):
    model = SshHostKey
    tag = TagFilterField(model)


# ---------------------------------------------------------------- Tag job
class TagJobForm(NetBoxModelForm):
    tag = DynamicModelChoiceField(queryset=Tag.objects.all(), required=False, label='Tag',
                                  help_text='Chọn tag có sẵn, hoặc nhập tên tag mới bên dưới')
    new_tag = forms.CharField(required=False, max_length=100, label='Or create a new tag',
                              help_text='vd. monitor-ssh, inventory-linux, maintenance. Tạo tag mới với tên này')
    new_tag_color = ColorField(required=False, initial='4caf50', label='New tag color',
                               help_text='Gợi ý: Monitor = Green, Inventory = Indigo, Maintenance = Orange')
    ssh_credential = DynamicModelChoiceField(queryset=SshCredential.objects.all(), required=False,
                                             label='SSH credential',
                                             help_text='Bắt buộc với Inventory và với Monitor phương thức SSH')
    snmp_credential = DynamicModelChoiceField(queryset=SnmpCredential.objects.all(), required=False,
                                              label='SNMP credential')
    templates = DynamicModelMultipleChoiceField(queryset=MonitorTemplate.objects.all(), required=False,
                                                label='Additional templates')
    comments = CommentField()

    fieldsets = (
        FieldSet('tag', 'new_tag', 'new_tag_color', name='Tag'),
        FieldSet('job_type', 'enabled', 'object_kind', 'description', 'tags', name='Job'),
        FieldSet('method', 'ssh_credential', 'snmp_credential', 'address_source', 'tcp_ports', 'templates',
                 name='Monitor settings'),
        FieldSet('interval', 'update_platform', 'update_resources', 'update_interfaces', 'update_ips',
                 'update_serial', name='Inventory settings'),
        FieldSet('maintenance_mode', name='Maintenance settings'),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # mô tả ngắn cho từng loại job ngay dưới ô chọn
        self.fields['job_type'].help_text = (
            'Monitor: giám sát + cảnh báo · Inventory: SSH vào máy, cập nhật thông tin vào NetBox · '
            'Maintenance: im cảnh báo đến khi gỡ tag')
        self.fields['object_kind'].help_text = 'Loại đối tượng job áp dụng khi được gắn tag'
        self.fields['enabled'].help_text = 'Tắt = tạm dừng job, vẫn giữ tag trên máy'

    class Meta:
        model = TagJob
        fields = ('tag', 'job_type', 'enabled', 'object_kind', 'description', 'method', 'address_source',
                  'tcp_ports', 'snmp_credential', 'ssh_credential', 'templates', 'interval', 'update_platform',
                  'update_resources', 'update_interfaces', 'update_ips', 'update_serial', 'maintenance_mode',
                  'tags', 'comments')

    def clean(self):
        from django.utils.text import slugify
        import re
        data = self.cleaned_data
        name = (data.get('new_tag') or '').strip()
        if not data.get('tag') and name:
            color = (data.get('new_tag_color') or '4caf50').lower()
            if not re.match(r'^[0-9a-f]{6}$', color):
                raise forms.ValidationError({'new_tag_color': 'Use 6 hex digits, e.g. 4caf50.'})
            tag, _ = Tag.objects.get_or_create(slug=slugify(name)[:100], defaults={
                'name': name, 'color': color, 'description': 'Tag job (Monitor → Tag jobs)'})
            data['tag'] = tag
            self.instance.tag = tag
        if not data.get('tag'):
            raise forms.ValidationError({'tag': 'Choose a tag or enter a new tag name.'})
        super().clean()
        return data


class TagJobFilterForm(NetBoxModelFilterSetForm):
    model = TagJob
    job_type = forms.MultipleChoiceField(choices=TagJob.JOB_TYPES, required=False, label='Job')
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(
        choices=[('', '---------'), ('true', 'Enabled'), ('false', 'Disabled')]))
    tag = TagFilterField(model)


# ---------------------------------------------------------------- Network map
class NetworkMapForm(NetBoxModelForm):
    """Sửa thông tin map (tên, mô tả). Site và nội dung sơ đồ đổi bằng Update from file / Rollback."""
    comments = CommentField()
    fieldsets = (FieldSet('name', 'description', 'tags', name='Network map'),)

    class Meta:
        model = NetworkMap
        fields = ('name', 'description', 'tags', 'comments')


class NetworkMapFilterForm(NetBoxModelFilterSetForm):
    model = NetworkMap
    site_id = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False, label='Site')
    tag = TagFilterField(model)


class NetworkMapRevisionFilterForm(NetBoxModelFilterSetForm):
    model = NetworkMapRevision
    map_id = DynamicModelMultipleChoiceField(queryset=NetworkMap.objects.all(), required=False, label='Network map')
    status = forms.MultipleChoiceField(choices=NetworkMapRevision.STATUS, required=False, label='Status')
    kind = forms.MultipleChoiceField(choices=NetworkMapRevision.KINDS, required=False, label='Type')


class MapFileField(forms.FileField):
    def __init__(self, **kwargs):
        from .netmap_formats import SUPPORTED
        super().__init__(label='Diagram file', help_text=f'Max 10 MB. {SUPPORTED}.', **kwargs)


class NetworkMapImportForm(forms.Form):
    """Nhập sơ đồ lần đầu -> map mới gắn với một site."""
    file = MapFileField()
    page = forms.CharField(max_length=100, required=False, label='Page',
                           help_text='File draw.io nhiều trang: số thứ tự (1, 2...) hoặc tên trang. Bỏ trống = trang đầu')
    name = forms.CharField(max_length=100, required=False, label='Map name',
                           help_text='Bỏ trống = theo tên site')
    site = forms.ModelChoiceField(queryset=Site.objects.filter(network_map__isnull=True), required=False,
                                  label='Existing site', help_text='Chỉ liệt kê site chưa có map. Bỏ trống để tạo site mới')
    new_site = forms.CharField(max_length=100, required=False, label='Or new site',
                               help_text='Tên site mới sẽ được tạo để chứa các thiết bị của sơ đồ')
    status = forms.ChoiceField(choices=(('active', 'Active'), ('planned', 'Planned'), ('staged', 'Staged')),
                               initial='active', label='Status of new devices')
    comment = forms.CharField(max_length=200, required=False, label='Comment')

    fieldsets = (
        FieldSet('file', 'page', 'name', name='Diagram'),
        FieldSet('site', 'new_site', name='Site'),
        FieldSet('status', 'comment', name='Options'),
    )

    def __init__(self, *args, require_new_site=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.require_new_site = require_new_site
        if require_new_site:
            # đã có map trong NetBox: sơ đồ khác được đẩy sang SITE MỚI (không ghi đè site đang có map)
            del self.fields['site']
            self.fields['new_site'].required = True
            self.fields['new_site'].label = 'New site'
            self.fields['new_site'].help_text = ('NetBox đã có network map: sơ đồ mới được tạo thành một site mới. '
                                                 'Muốn sửa map đang có thì dùng "Update from file" trên trang map đó')
            self.fieldsets = (FieldSet('file', 'page', 'name', name='Diagram'), FieldSet('new_site', name='Site'),
                              FieldSet('status', 'comment', name='Options'))

    def clean(self):
        data = super().clean()
        new = (data.get('new_site') or '').strip()
        if not self.require_new_site and not data.get('site') and not new:
            raise forms.ValidationError('Choose an existing site or enter a new site name.')
        if not self.require_new_site and data.get('site') and new:
            raise forms.ValidationError('Choose either an existing site or a new site, not both.')
        if new and Site.objects.filter(name__iexact=new).exists():
            raise forms.ValidationError({'new_site': f'Site "{new}" already exists.'})
        name = (data.get('name') or '').strip() or (data.get('site').name if data.get('site') else new)
        if NetworkMap.objects.filter(name__iexact=name).exists():
            raise forms.ValidationError({'name': f'A network map named "{name}" already exists.'})
        data['name'] = name
        data['new_site'] = new
        return data


class NetworkMapUpdateForm(forms.Form):
    file = MapFileField()
    page = forms.CharField(max_length=100, required=False, label='Page',
                           help_text='File draw.io nhiều trang: số thứ tự (1, 2...) hoặc tên trang. Bỏ trống = trang đầu')
    status = forms.ChoiceField(choices=(('active', 'Active'), ('planned', 'Planned'), ('staged', 'Staged')),
                               initial='active', label='Status of new devices')
    comment = forms.CharField(max_length=200, required=False, label='Comment',
                              help_text='vd. "Thêm switch tầng 3"')
    fieldsets = (FieldSet('file', 'page', 'status', 'comment', name='Update from file'),)


class CoverageBulkForm(forms.Form):
    """Thao tác hàng loạt trên trang Phủ giám sát."""
    ACTIONS = (('job_add', 'Add tag job (choose →)'), ('job_remove', 'Remove tag job (choose →)'),
               ('enable', 'Enable monitoring (add tag monitor)'), ('disable', 'Disable monitoring (remove tag monitor)'),
               ('exclude', 'Exclude (add tag no-monitor)'), ('include', 'Include (remove tag no-monitor)'),
               ('zabbix', 'Sync to Zabbix (add tag zabbix)'), ('unzabbix', 'Remove tag zabbix'))
    action = forms.ChoiceField(choices=ACTIONS, label='Action',
                               widget=forms.Select(attrs={'class': 'form-select form-select-sm w-auto'}))
    tag_job = forms.ModelChoiceField(queryset=TagJob.objects.select_related('tag'), required=False,
                                     empty_label='Tag job…', label='Tag job',
                                     widget=forms.Select(attrs={'class': 'form-select form-select-sm w-auto'}))

    def clean(self):
        data = super().clean()
        if data.get('action', '').startswith('job_') and not data.get('tag_job'):
            raise forms.ValidationError('Choose a tag job')
        return data
    method = forms.ChoiceField(choices=[('', 'Method: from profile / unchanged')] + list(MonitorProfile.METHODS),
                               required=False, label='Set method (custom field mon_method)',
                               widget=forms.Select(attrs={'class': 'form-select form-select-sm w-auto',
                                                          'title': 'Only with "Enable monitoring": sets custom field '
                                                                   'mon_method (overrides the profile)'}))

# =====================================================================================================
#  Inventory sync
# =====================================================================================================
class InventorySourceForm(NetBoxModelForm):
    site = DynamicModelChoiceField(queryset=Site.objects.all(), required=False, label='Site for new objects',
                                   help_text='Để trống = Default site trong Inventory settings')
    comments = CommentField()

    fieldsets = (
        FieldSet('name', 'kind', 'address', 'port', 'verify_tls', 'enabled', 'description', 'tags', name='Source'),
        FieldSet('username', 'token_id', 'password_secret', name='Read-only account'),
        FieldSet('site', name='New objects'),
        FieldSet('delay', 'timeout', 'guest_agent', 'domain', name='Advanced'),
    )

    class Meta:
        model = InventorySource
        fields = ('name', 'kind', 'address', 'port', 'verify_tls', 'enabled', 'description', 'username', 'token_id',
                  'password_secret', 'site', 'delay', 'timeout', 'guest_agent', 'domain', 'tags', 'comments')


class InventorySourceFilterForm(NetBoxModelFilterSetForm):
    model = InventorySource
    kind = forms.MultipleChoiceField(choices=InventorySource.KINDS, required=False, label='Type')
    last_status = forms.MultipleChoiceField(choices=(('ok', 'OK'), ('failed', 'Failed'), ('auth', 'Auth error')),
                                            required=False, label='Last status')
    enabled = forms.NullBooleanField(required=False, widget=forms.Select(
        choices=[('', '---------'), ('true', 'Enabled'), ('false', 'Disabled')]))
    tag = TagFilterField(model)


class InventoryRunFilterForm(NetBoxModelFilterSetForm):
    model = InventoryRun
    status = forms.MultipleChoiceField(choices=InventoryRun.STATUS, required=False)
    mode = forms.MultipleChoiceField(choices=InventoryRun.MODES, required=False)
    trigger = forms.MultipleChoiceField(choices=InventoryRun.TRIGGERS, required=False)


class InventorySettingsForm(NetBoxModelForm):
    default_site = DynamicModelChoiceField(queryset=Site.objects.all(), required=False, label='Default site')
    server_role = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False, label='Server role')
    chassis_role = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False,
                                           label='Blade chassis role')
    vm_role = DynamicModelChoiceField(queryset=DeviceRole.objects.all(), required=False, label='VM role')
    tenant = DynamicModelChoiceField(queryset=Tenant.objects.all(), required=False, label='Tenant for new objects')
    exclude = forms.CharField(required=False, widget=forms.Textarea(attrs={'rows': 4, 'class': 'font-monospace'}),
                              label='Exclude patterns',
                              help_text=InventorySettings._meta.get_field('exclude').help_text)

    class Meta:
        model = InventorySettings
        fields = ('allow_apply', 'schedule', 'schedule_interval', 'schedule_hour', 'stale_after', 'exclude',
                  'default_site', 'server_role', 'chassis_role', 'vm_role', 'tenant')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields.pop('tags', None)
        current = self.instance.effective_policy()
        for key, (label, default) in INVENTORY_POLICY.items():
            self.fields[f'policy_{key}'] = forms.ChoiceField(
                choices=POLICY_CHOICES if key != 'cable' else (('review', 'Needs approval'), ('off', 'Off')),
                initial=current[key], label=label, help_text=f'Mặc định: {dict(POLICY_CHOICES)[default]}')
        self.fieldsets = (
            FieldSet('allow_apply', name='Safety'),
            FieldSet('schedule', 'schedule_interval', 'schedule_hour', name='Schedule'),
            FieldSet('default_site', 'server_role', 'chassis_role', 'vm_role', 'tenant', name='New objects'),
            FieldSet('stale_after', 'exclude', name='Missing / excluded objects'),
            FieldSet(*[f'policy_{k}' for k in INVENTORY_POLICY], name='Change policy'),
        )

    def save(self, *args, **kwargs):
        self.instance.policy = {k: self.cleaned_data[f'policy_{k}'] for k in INVENTORY_POLICY}
        return super().save(*args, **kwargs)