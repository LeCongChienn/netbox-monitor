# REST API (cần cho event rule / webhook của NetBox và để tích hợp bên ngoài)
from django.contrib.contenttypes.models import ContentType
from rest_framework import serializers

from dcim.models import Device, DeviceRole, DeviceType, Platform, Site
from extras.models import Tag
from netbox.api.fields import ChoiceField, ContentTypeField
from netbox.api.serializers import NetBoxModelSerializer
from tenancy.models import ContactRole
from virtualization.models import Cluster, VirtualMachine

from ..choices import MaintenanceModeChoices, OperatorChoices, SeverityChoices
from ..models import (
    Action, Maintenance, MonitorProfile, MonitorTemplate, NetworkMap, NetworkMapRevision, Problem, SnmpCredential,
    SshCredential, SshHostKey, TagJob, Trigger, WebCheck,
)


def pk_many(qs):
    return serializers.PrimaryKeyRelatedField(queryset=qs, many=True, required=False)


class MonitorTemplateSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:monitortemplate-detail')
    platforms = pk_many(Platform.objects.all())
    roles = pk_many(DeviceRole.objects.all())
    match_tags = pk_many(Tag.objects.all())
    devices = pk_many(Device.objects.all())
    virtual_machines = pk_many(VirtualMachine.objects.all())
    web_checks = pk_many(WebCheck.objects.all())

    class Meta:
        model = MonitorTemplate
        fields = ('id', 'url', 'display', 'name', 'description', 'apply_to_all', 'platforms', 'roles', 'match_tags',
                  'devices', 'virtual_machines', 'web_checks', 'comments', 'tags', 'custom_fields', 'created', 'last_updated')
        brief_fields = ('id', 'url', 'display', 'name', 'description')


class TriggerSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:trigger-detail')
    template = serializers.PrimaryKeyRelatedField(queryset=MonitorTemplate.objects.all(), required=False,
                                                  allow_null=True)
    device = serializers.PrimaryKeyRelatedField(queryset=Device.objects.all(), required=False, allow_null=True)
    virtual_machine = serializers.PrimaryKeyRelatedField(queryset=VirtualMachine.objects.all(), required=False,
                                                         allow_null=True)
    web_check = serializers.PrimaryKeyRelatedField(queryset=WebCheck.objects.all(), required=False, allow_null=True)
    operator = ChoiceField(choices=OperatorChoices)
    severity = ChoiceField(choices=SeverityChoices)

    class Meta:
        model = Trigger
        fields = ('id', 'url', 'display', 'name', 'item_key', 'operator', 'threshold', 'duration',
                  'recovery_threshold', 'severity', 'enabled', 'template', 'device', 'virtual_machine', 'web_check',
                  'description',
                  'comments', 'tags', 'custom_fields', 'created', 'last_updated')
        brief_fields = ('id', 'url', 'display', 'name', 'severity')


class MaintenanceSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:maintenance-detail')
    mode = ChoiceField(choices=MaintenanceModeChoices)
    devices = pk_many(Device.objects.all())
    virtual_machines = pk_many(VirtualMachine.objects.all())
    sites = pk_many(Site.objects.all())
    clusters = pk_many(Cluster.objects.all())

    class Meta:
        model = Maintenance
        fields = ('id', 'url', 'display', 'name', 'description', 'start', 'end', 'mode', 'devices',
                  'virtual_machines', 'sites', 'clusters', 'comments', 'tags', 'custom_fields', 'created',
                  'last_updated')
        brief_fields = ('id', 'url', 'display', 'name', 'start', 'end')


class ActionSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:action-detail')
    min_severity = ChoiceField(choices=SeverityChoices)
    contact_role = serializers.PrimaryKeyRelatedField(queryset=ContactRole.objects.all(), required=False,
                                                      allow_null=True)

    class Meta:
        model = Action
        fields = ('id', 'url', 'display', 'name', 'enabled', 'min_severity', 'notify_recovery', 'repeat_minutes',
                  'send_email', 'contact_role', 'emails', 'telegram_chat_ids', 'webhook_url', 'description', 'comments', 'tags', 'custom_fields', 'created',
                  'last_updated')
        brief_fields = ('id', 'url', 'display', 'name')


class ProblemSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:problem-detail')
    object_type = ContentTypeField(queryset=ContentType.objects.all())
    severity = ChoiceField(choices=SeverityChoices)
    trigger = serializers.PrimaryKeyRelatedField(queryset=Trigger.objects.all(), required=False, allow_null=True)
    status = serializers.CharField(source='status_label', read_only=True)

    class Meta:
        model = Problem
        fields = ('id', 'url', 'display', 'status', 'name', 'severity', 'object_type', 'object_id', 'object_repr',
                  'item_key', 'value', 'last_value', 'opdata', 'started', 'resolved', 'acknowledged', 'ack_user',
                  'ack_time', 'ack_comment', 'in_maintenance', 'notified_at', 'trigger', 'tags', 'custom_fields',
                  'created', 'last_updated')
        read_only_fields = ('ack_user',)
        brief_fields = ('id', 'url', 'display', 'name', 'severity', 'object_repr', 'started', 'resolved')


class SnmpCredentialSerializer(NetBoxModelSerializer):
    """community / password chỉ GHI được qua API, không bao giờ trả về."""
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:snmpcredential-detail')
    community = serializers.CharField(write_only=True, required=False, allow_blank=True)
    auth_password = serializers.CharField(write_only=True, required=False, allow_blank=True)
    priv_password = serializers.CharField(write_only=True, required=False, allow_blank=True)

    class Meta:
        model = SnmpCredential
        fields = ('id', 'url', 'display', 'name', 'version', 'community', 'security_name', 'security_level',
                  'auth_protocol', 'auth_password', 'priv_protocol', 'priv_password', 'port', 'timeout', 'retries',
                  'description', 'comments', 'tags', 'custom_fields', 'created', 'last_updated')
        brief_fields = ('id', 'url', 'display', 'name', 'version')


class MonitorProfileSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:monitorprofile-detail')
    sites = pk_many(Site.objects.all())
    roles = pk_many(DeviceRole.objects.all())
    platforms = pk_many(Platform.objects.all())
    device_types = pk_many(DeviceType.objects.all())
    clusters = pk_many(Cluster.objects.all())
    match_tags = pk_many(Tag.objects.all())
    templates = pk_many(MonitorTemplate.objects.all())
    credential = serializers.PrimaryKeyRelatedField(queryset=SnmpCredential.objects.all(), required=False,
                                                    allow_null=True)
    ssh_credential = serializers.PrimaryKeyRelatedField(queryset=SshCredential.objects.all(), required=False,
                                                        allow_null=True)

    class Meta:
        model = MonitorProfile
        fields = ('id', 'url', 'display', 'name', 'description', 'enabled', 'weight', 'auto_enroll', 'object_kind',
                  'sites', 'roles', 'platforms', 'device_types', 'clusters', 'match_tags', 'active_only', 'method',
                  'address_source', 'tcp_ports', 'credential', 'ssh_credential', 'templates', 'zabbix_sync',
                  'comments', 'tags', 'custom_fields', 'created', 'last_updated')
        brief_fields = ('id', 'url', 'display', 'name', 'method')


class SshCredentialSerializer(NetBoxModelSerializer):
    """password / private_key / passphrase chỉ GHI được (lưu mã hoá), không bao giờ trả về.
    Bỏ trống khi PATCH = giữ nguyên."""
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:sshcredential-detail')
    password = serializers.CharField(write_only=True, required=False, allow_blank=True, style={'input_type': 'password'})
    private_key = serializers.CharField(write_only=True, required=False, allow_blank=True)
    passphrase = serializers.CharField(write_only=True, required=False, allow_blank=True)
    has_secret = serializers.SerializerMethodField()

    class Meta:
        model = SshCredential
        fields = ('id', 'url', 'display', 'name', 'username', 'auth_type', 'key_file', 'password', 'private_key',
                  'passphrase', 'has_secret', 'port', 'timeout', 'description', 'comments', 'tags', 'custom_fields',
                  'created', 'last_updated')
        brief_fields = ('id', 'url', 'display', 'name', 'username')

    def get_has_secret(self, obj):
        return bool(obj.password or obj.private_key or obj.key_file)

    def update(self, instance, validated_data):
        for f in SshCredential.SECRET_FIELDS:
            if not validated_data.get(f):
                validated_data.pop(f, None)
        return super().update(instance, validated_data)


class SshHostKeySerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:sshhostkey-detail')

    class Meta:
        model = SshHostKey
        fields = ('id', 'url', 'display', 'address', 'port', 'key_type', 'public_key', 'fingerprint', 'last_seen',
                  'mismatch', 'comments', 'tags', 'custom_fields', 'created', 'last_updated')
        read_only_fields = ('fingerprint', 'last_seen', 'mismatch')
        brief_fields = ('id', 'url', 'display', 'address', 'port', 'fingerprint')

    def validate(self, data):
        import base64
        import hashlib
        data = super().validate(data)
        key = data.get('public_key')
        if key:
            try:
                raw = base64.b64decode(key, validate=True)
            except ValueError:
                raise serializers.ValidationError({'public_key': 'Invalid base64 key.'})
            data['fingerprint'] = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        return data


class TagJobSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:tagjob-detail')
    tag = serializers.PrimaryKeyRelatedField(queryset=Tag.objects.all())
    ssh_credential = serializers.PrimaryKeyRelatedField(queryset=SshCredential.objects.all(), required=False,
                                                        allow_null=True)
    snmp_credential = serializers.PrimaryKeyRelatedField(queryset=SnmpCredential.objects.all(), required=False,
                                                         allow_null=True)
    templates = pk_many(MonitorTemplate.objects.all())

    class Meta:
        model = TagJob
        fields = ('id', 'url', 'display', 'tag', 'job_type', 'enabled', 'object_kind', 'description', 'method',
                  'address_source', 'tcp_ports', 'snmp_credential', 'ssh_credential', 'templates', 'interval',
                  'update_platform', 'update_resources', 'update_interfaces', 'update_ips', 'update_serial',
                  'maintenance_mode', 'comments', 'tags', 'custom_fields', 'created', 'last_updated')
        brief_fields = ('id', 'url', 'display', 'tag', 'job_type')


class WebCheckSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:webcheck-detail')
    device = serializers.PrimaryKeyRelatedField(queryset=Device.objects.all(), required=False, allow_null=True)
    virtual_machine = serializers.PrimaryKeyRelatedField(queryset=VirtualMachine.objects.all(), required=False,
                                                         allow_null=True)
    target_url = serializers.CharField(source='url')

    class Meta:
        model = WebCheck
        fields = ('id', 'url', 'display', 'name', 'target_url', 'method', 'expected_codes', 'match_text', 'timeout',
                  'verify_ssl', 'follow_redirects', 'enabled', 'device', 'virtual_machine', 'status', 'last_code',
                  'last_time', 'cert_expiry', 'last_checked', 'last_error', 'description', 'comments', 'tags',
                  'custom_fields', 'created', 'last_updated')
        read_only_fields = ('status', 'last_code', 'last_time', 'cert_expiry', 'last_checked', 'last_error')
        brief_fields = ('id', 'url', 'display', 'name', 'status')


class NetworkMapSerializer(NetBoxModelSerializer):
    """Chỉ đọc qua API (nhập / cập nhật / rollback cần xem trước + xác nhận trên giao diện)."""
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:networkmap-detail')
    site = serializers.PrimaryKeyRelatedField(read_only=True)
    current_revision = serializers.PrimaryKeyRelatedField(read_only=True)

    class Meta:
        model = NetworkMap
        fields = ('id', 'url', 'display', 'name', 'site', 'description', 'current_revision', 'comments', 'tags',
                  'custom_fields', 'created', 'last_updated')
        brief_fields = ('id', 'url', 'display', 'name')


class NetworkMapRevisionSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(view_name='plugins-api:netbox_monitor-api:networkmaprevision-detail')
    map = serializers.PrimaryKeyRelatedField(read_only=True)
    user = serializers.StringRelatedField(read_only=True)

    class Meta:
        model = NetworkMapRevision
        # không trả về nội dung file (content) và topology đầy đủ
        fields = ('id', 'url', 'display', 'map', 'number', 'status', 'kind', 'file_name', 'file_format', 'file_size',
                  'sha256', 'fingerprint', 'comment', 'user', 'applied', 'result', 'tags', 'custom_fields', 'created',
                  'last_updated')
        brief_fields = ('id', 'url', 'display', 'number', 'status')