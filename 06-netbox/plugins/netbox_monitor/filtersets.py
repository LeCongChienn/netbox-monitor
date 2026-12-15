import django_filters
from django.db.models import Q

from dcim.models import Device, Site
from netbox.filtersets import NetBoxModelFilterSet
from virtualization.models import Cluster, VirtualMachine

from .choices import MaintenanceModeChoices, ProblemStatusChoices, SeverityChoices
from .models import (
    Action, InventoryRun, InventorySource, Maintenance, MonitorProfile, MonitorTemplate, NetworkMap, NetworkMapRevision, Problem, SnmpCredential,
    SshCredential, SshHostKey, TagJob, Trigger, WebCheck,
)


class MonitorTemplateFilterSet(NetBoxModelFilterSet):
    class Meta:
        model = MonitorTemplate
        fields = ('id', 'name', 'apply_to_all')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))


class TriggerFilterSet(NetBoxModelFilterSet):
    template_id = django_filters.ModelMultipleChoiceFilter(queryset=MonitorTemplate.objects.all())
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all())
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(queryset=VirtualMachine.objects.all())
    web_check_id = django_filters.ModelMultipleChoiceFilter(queryset=WebCheck.objects.all())
    severity = django_filters.MultipleChoiceFilter(choices=SeverityChoices)

    class Meta:
        model = Trigger
        fields = ('id', 'name', 'item_key', 'enabled', 'operator')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(item_key__icontains=value)
                               | Q(description__icontains=value))


class MaintenanceFilterSet(NetBoxModelFilterSet):
    mode = django_filters.MultipleChoiceFilter(choices=MaintenanceModeChoices)
    device_id = django_filters.ModelMultipleChoiceFilter(field_name='devices', queryset=Device.objects.all())
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(field_name='virtual_machines',
                                                                  queryset=VirtualMachine.objects.all())
    site_id = django_filters.ModelMultipleChoiceFilter(field_name='sites', queryset=Site.objects.all())
    cluster_id = django_filters.ModelMultipleChoiceFilter(field_name='clusters', queryset=Cluster.objects.all())
    active = django_filters.BooleanFilter(method='filter_active')

    class Meta:
        model = Maintenance
        fields = ('id', 'name')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))

    def filter_active(self, queryset, name, value):
        from django.utils import timezone
        now = timezone.now()
        q = Q(start__lte=now, end__gte=now)
        return queryset.filter(q) if value else queryset.exclude(q)


class ActionFilterSet(NetBoxModelFilterSet):
    min_severity = django_filters.MultipleChoiceFilter(choices=SeverityChoices)

    class Meta:
        model = Action
        fields = ('id', 'name', 'enabled', 'notify_recovery')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(emails__icontains=value))


class ProblemFilterSet(NetBoxModelFilterSet):
    severity = django_filters.MultipleChoiceFilter(choices=SeverityChoices)
    status = django_filters.ChoiceFilter(choices=ProblemStatusChoices, method='filter_status')
    trigger_id = django_filters.ModelMultipleChoiceFilter(queryset=Trigger.objects.all())
    device_id = django_filters.NumberFilter(method='filter_device')
    virtual_machine_id = django_filters.NumberFilter(method='filter_vm')
    web_check_id = django_filters.NumberFilter(method='filter_web')
    source = django_filters.ChoiceFilter(choices=(('netbox', 'NetBox'), ('zabbix', 'Zabbix')), method='filter_source')
    started_after = django_filters.DateTimeFilter(field_name='started', lookup_expr='gte')
    started_before = django_filters.DateTimeFilter(field_name='started', lookup_expr='lte')

    class Meta:
        model = Problem
        fields = ('id', 'object_type', 'object_id', 'item_key', 'acknowledged', 'in_maintenance')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(object_repr__icontains=value)
                               | Q(item_key__icontains=value) | Q(opdata__icontains=value))

    def filter_status(self, queryset, name, value):
        if value == ProblemStatusChoices.ACTIVE:
            return queryset.filter(resolved__isnull=True)
        if value == ProblemStatusChoices.RESOLVED:
            return queryset.filter(resolved__isnull=False)
        return queryset

    def _by_host(self, queryset, model, value):
        from django.contrib.contenttypes.models import ContentType
        return queryset.filter(object_type=ContentType.objects.get_for_model(model), object_id=value)

    def filter_device(self, queryset, name, value):
        return self._by_host(queryset, Device, value)

    def filter_vm(self, queryset, name, value):
        return self._by_host(queryset, VirtualMachine, value)

    def filter_web(self, queryset, name, value):
        return self._by_host(queryset, WebCheck, value)

    def filter_source(self, queryset, name, value):
        q = Q(item_key__startswith='zabbix:')
        return queryset.filter(q) if value == 'zabbix' else queryset.exclude(q)


class WebCheckFilterSet(NetBoxModelFilterSet):
    status = django_filters.MultipleChoiceFilter(choices=(('ok', 'OK'), ('warning', 'Warning'), ('down', 'Down'),
                                                          ('unknown', 'Unknown')))
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all())
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(queryset=VirtualMachine.objects.all())

    class Meta:
        model = WebCheck
        fields = ('id', 'name', 'url', 'enabled', 'method')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(url__icontains=value) | Q(description__icontains=value))

class SnmpCredentialFilterSet(NetBoxModelFilterSet):
    class Meta:
        model = SnmpCredential
        fields = ('id', 'name', 'version', 'port')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value)
                               | Q(security_name__icontains=value))


class SshCredentialFilterSet(NetBoxModelFilterSet):
    auth_type = django_filters.MultipleChoiceFilter(choices=SshCredential.AUTH)

    class Meta:
        model = SshCredential
        fields = ('id', 'name', 'username', 'port')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(username__icontains=value)
                               | Q(description__icontains=value))


class SshHostKeyFilterSet(NetBoxModelFilterSet):
    class Meta:
        model = SshHostKey
        fields = ('id', 'address', 'port', 'key_type', 'fingerprint')

    def search(self, queryset, name, value):
        return queryset.filter(Q(address__icontains=value) | Q(fingerprint__icontains=value))


class TagJobFilterSet(NetBoxModelFilterSet):
    job_type = django_filters.MultipleChoiceFilter(choices=TagJob.JOB_TYPES)
    ssh_credential_id = django_filters.ModelMultipleChoiceFilter(queryset=SshCredential.objects.all())
    snmp_credential_id = django_filters.ModelMultipleChoiceFilter(queryset=SnmpCredential.objects.all())

    class Meta:
        model = TagJob
        fields = ('id', 'enabled', 'object_kind', 'method')

    def search(self, queryset, name, value):
        return queryset.filter(Q(tag__name__icontains=value) | Q(tag__slug__icontains=value)
                               | Q(description__icontains=value))


class NetworkMapFilterSet(NetBoxModelFilterSet):
    site_id = django_filters.ModelMultipleChoiceFilter(queryset=Site.objects.all())

    class Meta:
        model = NetworkMap
        fields = ('id', 'name')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value)
                               | Q(site__name__icontains=value))


class NetworkMapRevisionFilterSet(NetBoxModelFilterSet):
    map_id = django_filters.ModelMultipleChoiceFilter(queryset=NetworkMap.objects.all())
    status = django_filters.MultipleChoiceFilter(choices=NetworkMapRevision.STATUS)
    kind = django_filters.MultipleChoiceFilter(choices=NetworkMapRevision.KINDS)

    class Meta:
        model = NetworkMapRevision
        fields = ('id', 'number', 'file_format')

    def search(self, queryset, name, value):
        return queryset.filter(Q(file_name__icontains=value) | Q(comment__icontains=value))


class MonitorProfileFilterSet(NetBoxModelFilterSet):
    method = django_filters.MultipleChoiceFilter(choices=MonitorProfile.METHODS)
    credential_id = django_filters.ModelMultipleChoiceFilter(queryset=SnmpCredential.objects.all())
    ssh_credential_id = django_filters.ModelMultipleChoiceFilter(queryset=SshCredential.objects.all())
    site_id = django_filters.ModelMultipleChoiceFilter(field_name='sites', queryset=Site.objects.all())

    class Meta:
        model = MonitorProfile
        fields = ('id', 'name', 'enabled', 'auto_enroll', 'object_kind', 'zabbix_sync')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(description__icontains=value))

class InventorySourceFilterSet(NetBoxModelFilterSet):
    kind = django_filters.MultipleChoiceFilter(choices=InventorySource.KINDS)
    last_status = django_filters.MultipleChoiceFilter(choices=(('ok', 'OK'), ('failed', 'Failed'),
                                                               ('auth', 'Auth error')))
    site_id = django_filters.ModelMultipleChoiceFilter(queryset=Site.objects.all())

    class Meta:
        model = InventorySource
        fields = ('id', 'name', 'address', 'enabled', 'username', 'password_secret')

    def search(self, queryset, name, value):
        return queryset.filter(Q(name__icontains=value) | Q(address__icontains=value) |
                               Q(description__icontains=value))


class InventoryRunFilterSet(NetBoxModelFilterSet):
    status = django_filters.MultipleChoiceFilter(choices=InventoryRun.STATUS)
    mode = django_filters.MultipleChoiceFilter(choices=InventoryRun.MODES)
    trigger = django_filters.MultipleChoiceFilter(choices=InventoryRun.TRIGGERS)
    source_id = django_filters.ModelMultipleChoiceFilter(field_name='sources', queryset=InventorySource.objects.all())

    class Meta:
        model = InventoryRun
        fields = ('id', 'status', 'mode', 'trigger')

    def search(self, queryset, name, value):
        return queryset.filter(Q(message__icontains=value) | Q(report__icontains=value))