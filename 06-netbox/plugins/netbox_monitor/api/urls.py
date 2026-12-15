from netbox.api.routers import NetBoxRouter

from . import views

app_name = 'netbox_monitor-api'

router = NetBoxRouter()
router.register('templates', views.MonitorTemplateViewSet)
router.register('triggers', views.TriggerViewSet)
router.register('maintenances', views.MaintenanceViewSet)
router.register('actions', views.ActionViewSet)
router.register('problems', views.ProblemViewSet)
router.register('web-checks', views.WebCheckViewSet)
router.register('snmp-credentials', views.SnmpCredentialViewSet)
router.register('profiles', views.MonitorProfileViewSet)
router.register('ssh-credentials', views.SshCredentialViewSet)
router.register('ssh-host-keys', views.SshHostKeyViewSet)
router.register('tag-jobs', views.TagJobViewSet)
router.register('maps', views.NetworkMapViewSet)
router.register('map-revisions', views.NetworkMapRevisionViewSet)

from django.urls import path  # noqa: E402

from . import invsync  # noqa: E402

urlpatterns = router.urls + [
    path('inventory/claim/', invsync.ClaimView.as_view(), name='inventory_claim'),
    path('inventory/runs/<int:pk>/result/', invsync.ResultView.as_view(), name='inventory_result'),
]
