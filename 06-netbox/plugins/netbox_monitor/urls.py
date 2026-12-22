from django.urls import include, path

from utilities.urls import get_model_urls

from . import clear_views, invsync_views, scan_views, views, zabbix_views  # noqa: F401  (đăng ký view bằng @register_model_view)
from .firstrun import FirstRunSetupView

urlpatterns = [
    # Khởi tạo lần đầu: tạo tài khoản admin (chỉ mở khi chưa có admin, không cần đăng nhập)
    path('setup/', FirstRunSetupView.as_view(), name='first_run_setup'),

    # Scan & discovery: nút chạy các script quét / đồng bộ
    path('scan/', scan_views.ScanView.as_view(), name='scan'),
    path('scan/<str:key>/', scan_views.ScanView.as_view(), name='scan_run'),
    # không đặt dưới scan/: sidebar tô sáng mục có link là tiền tố của URL
    path('scan-review/', scan_views.ScanReviewView.as_view(), name='scan_review'),

    # Kết nối Zabbix có sẵn (tuỳ chọn)
    path('zabbix/settings/', zabbix_views.ZabbixSettingsView.as_view(), name='zabbix_settings'),
    # Dựng Network map từ device + cable đang có
    path('maps/build/', views.NetworkMapBuildView.as_view(), name='networkmap_build'),

    # Clear data: xoá theo nhóm + rollback (chỉ superuser)
    path('clear/', clear_views.ClearView.as_view(), name='clear'),
    path('clear/history/', clear_views.ClearHistoryView.as_view(), name='clear_history'),
    path('clear/<int:pk>/rollback/', clear_views.ClearRollbackView.as_view(), name='clear_rollback'),
    path('clear/<int:pk>/delete/', clear_views.ClearDeleteView.as_view(), name='clear_delete'),

    # Inventory sync (điều khiển collector 10-collector bằng giao diện)
    path('inventory/', invsync_views.InventoryOverviewView.as_view(), name='inventory'),
    # Đường dẫn riêng cho menu: thanh menu NetBox coi link là "đang mở" nếu nó nằm BẤT KỲ đâu trong URL,
    # nên link /inventory/ sẽ sáng cả ở Pending/Runs/Sources.
    path('inventory/overview/', invsync_views.InventoryOverviewView.as_view(), name='inventory_overview'),
    path('inventory/run/', invsync_views.InventoryRunNowView.as_view(), name='inventory_run'),
    path('inventory/pending/', invsync_views.InventoryPendingView.as_view(), name='inventory_pending'),
    path('inventory/decide/', invsync_views.InventoryDecideView.as_view(), name='inventory_decide'),
    path('inventory/decisions/', invsync_views.InventoryDecisionsView.as_view(), name='inventory_decisions'),
    path('inventory/settings/', invsync_views.InventorySettingsView.as_view(), name='inventory_settings'),
    path('inventory/sources/', include(get_model_urls('netbox_monitor', 'inventorysource', detail=False))),
    path('inventory/sources/<int:pk>/', include(get_model_urls('netbox_monitor', 'inventorysource'))),
    path('inventory/runs/', include(get_model_urls('netbox_monitor', 'inventoryrun', detail=False))),
    path('inventory/runs/<int:pk>/', include(get_model_urls('netbox_monitor', 'inventoryrun'))),

    path('', views.OverviewView.as_view(), name='overview'),
    path('dashboard/', views.OverviewView.as_view(), name='dashboard'),  # link menu (xem inventory/overview/)
    path('latest/', views.LatestDataView.as_view(), name='latest'),
    path('items/<int:pk>/', views.ItemView.as_view(), name='item'),
    path('sla/', views.SlaView.as_view(), name='sla'),
    path('map/', views.MapView.as_view(), name='map'),
    path('map/data/', views.MapDataView.as_view(), name='map_data'),
    path('maps/', include(get_model_urls('netbox_monitor', 'networkmap', detail=False))),
    path('maps/<int:pk>/', include(get_model_urls('netbox_monitor', 'networkmap'))),
    path('maps/pending/<int:pk>/', views.NetworkMapPendingView.as_view(), name='networkmap_pending'),
    path('map-revisions/', include(get_model_urls('netbox_monitor', 'networkmaprevision', detail=False))),
    path('map-revisions/<int:pk>/', include(get_model_urls('netbox_monitor', 'networkmaprevision'))),
    path('coverage/', views.CoverageView.as_view(), name='coverage'),
    path('system/', views.SystemView.as_view(), name='system'),
    path('test/<str:kind>/<int:pk>/', views.HostTestView.as_view(), name='host_test'),
    path('snmp-credentials/', include(get_model_urls('netbox_monitor', 'snmpcredential', detail=False))),
    path('snmp-credentials/<int:pk>/', include(get_model_urls('netbox_monitor', 'snmpcredential'))),
    path('ssh-credentials/', include(get_model_urls('netbox_monitor', 'sshcredential', detail=False))),
    path('ssh-credentials/<int:pk>/', include(get_model_urls('netbox_monitor', 'sshcredential'))),
    path('ssh-host-keys/', include(get_model_urls('netbox_monitor', 'sshhostkey', detail=False))),
    path('ssh-host-keys/<int:pk>/', include(get_model_urls('netbox_monitor', 'sshhostkey'))),
    path('tag-jobs/', include(get_model_urls('netbox_monitor', 'tagjob', detail=False))),
    path('tag-jobs/<int:pk>/', include(get_model_urls('netbox_monitor', 'tagjob'))),
    path('profiles/', include(get_model_urls('netbox_monitor', 'monitorprofile', detail=False))),
    path('profiles/<int:pk>/', include(get_model_urls('netbox_monitor', 'monitorprofile'))),
    path('web-checks/', include(get_model_urls('netbox_monitor', 'webcheck', detail=False))),
    path('web-checks/<int:pk>/', include(get_model_urls('netbox_monitor', 'webcheck'))),

    path('problems/', include(get_model_urls('netbox_monitor', 'problem', detail=False))),
    path('problems/<int:pk>/', include(get_model_urls('netbox_monitor', 'problem'))),
    path('templates/', include(get_model_urls('netbox_monitor', 'monitortemplate', detail=False))),
    path('templates/<int:pk>/', include(get_model_urls('netbox_monitor', 'monitortemplate'))),
    path('triggers/', include(get_model_urls('netbox_monitor', 'trigger', detail=False))),
    path('triggers/<int:pk>/', include(get_model_urls('netbox_monitor', 'trigger'))),
    path('maintenances/', include(get_model_urls('netbox_monitor', 'maintenance', detail=False))),
    path('maintenances/<int:pk>/', include(get_model_urls('netbox_monitor', 'maintenance'))),
    path('actions/', include(get_model_urls('netbox_monitor', 'action', detail=False))),
    path('actions/<int:pk>/', include(get_model_urls('netbox_monitor', 'action'))),
]
