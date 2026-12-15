from netbox.api.viewsets import NetBoxModelViewSet

from .. import filtersets
from ..models import (
    Action, Maintenance, MonitorProfile, MonitorTemplate, NetworkMap, NetworkMapRevision, Problem, SnmpCredential,
    SshCredential, SshHostKey, TagJob, Trigger, WebCheck,
)
from . import serializers


class MonitorTemplateViewSet(NetBoxModelViewSet):
    queryset = MonitorTemplate.objects.prefetch_related('platforms', 'roles', 'match_tags', 'devices',
                                                        'virtual_machines', 'tags')
    serializer_class = serializers.MonitorTemplateSerializer
    filterset_class = filtersets.MonitorTemplateFilterSet


class TriggerViewSet(NetBoxModelViewSet):
    queryset = Trigger.objects.prefetch_related('tags')
    serializer_class = serializers.TriggerSerializer
    filterset_class = filtersets.TriggerFilterSet


class MaintenanceViewSet(NetBoxModelViewSet):
    queryset = Maintenance.objects.prefetch_related('devices', 'virtual_machines', 'sites', 'clusters', 'tags')
    serializer_class = serializers.MaintenanceSerializer
    filterset_class = filtersets.MaintenanceFilterSet


class ActionViewSet(NetBoxModelViewSet):
    queryset = Action.objects.prefetch_related('tags')
    serializer_class = serializers.ActionSerializer
    filterset_class = filtersets.ActionFilterSet


class ProblemViewSet(NetBoxModelViewSet):
    queryset = Problem.objects.prefetch_related('tags')
    serializer_class = serializers.ProblemSerializer
    filterset_class = filtersets.ProblemFilterSet


class WebCheckViewSet(NetBoxModelViewSet):
    queryset = WebCheck.objects.prefetch_related('tags')
    serializer_class = serializers.WebCheckSerializer
    filterset_class = filtersets.WebCheckFilterSet


class SnmpCredentialViewSet(NetBoxModelViewSet):
    queryset = SnmpCredential.objects.prefetch_related('tags')
    serializer_class = serializers.SnmpCredentialSerializer
    filterset_class = filtersets.SnmpCredentialFilterSet


class SshCredentialViewSet(NetBoxModelViewSet):
    queryset = SshCredential.objects.prefetch_related('tags')
    serializer_class = serializers.SshCredentialSerializer
    filterset_class = filtersets.SshCredentialFilterSet


class SshHostKeyViewSet(NetBoxModelViewSet):
    queryset = SshHostKey.objects.prefetch_related('tags')
    serializer_class = serializers.SshHostKeySerializer
    filterset_class = filtersets.SshHostKeyFilterSet


class TagJobViewSet(NetBoxModelViewSet):
    queryset = TagJob.objects.select_related('tag', 'ssh_credential', 'snmp_credential').prefetch_related(
        'templates', 'tags')
    serializer_class = serializers.TagJobSerializer
    filterset_class = filtersets.TagJobFilterSet


class NetworkMapViewSet(NetBoxModelViewSet):
    # chỉ đọc: nhập / cập nhật / rollback phải qua giao diện (xem trước + xác nhận)
    http_method_names = ['get', 'head', 'options']
    queryset = NetworkMap.objects.select_related('site', 'current_revision').prefetch_related('tags')
    serializer_class = serializers.NetworkMapSerializer
    filterset_class = filtersets.NetworkMapFilterSet


class NetworkMapRevisionViewSet(NetBoxModelViewSet):
    http_method_names = ['get', 'head', 'options']
    queryset = NetworkMapRevision.objects.exclude(status='pending').select_related('map', 'user').defer(
        'content', 'topology').prefetch_related('tags')
    serializer_class = serializers.NetworkMapRevisionSerializer
    filterset_class = filtersets.NetworkMapRevisionFilterSet


class MonitorProfileViewSet(NetBoxModelViewSet):
    queryset = MonitorProfile.objects.prefetch_related('sites', 'roles', 'platforms', 'device_types', 'clusters',
                                                       'match_tags', 'templates', 'tags')
    serializer_class = serializers.MonitorProfileSerializer
    filterset_class = filtersets.MonitorProfileFilterSet