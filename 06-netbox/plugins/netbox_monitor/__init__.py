# Plugin nội bộ: giám sát kiểu Zabbix ngay trong NetBox, dữ liệu phần cứng của NetBox giữ nguyên.
#   - Menu "Monitor", bảng tổng quan, Problems (severity / acknowledge), Latest data + biểu đồ
#   - Template / Trigger / Action (email) / Maintenance cấu hình trên giao diện
#   - Tab "Monitoring" trên trang Device / VM
# Số liệu do custom script HealthCheck (scripts/health_check.py) thu thập mỗi phút rồi giao cho engine.py.
from netbox.plugins import PluginConfig


class MonitorConfig(PluginConfig):
    name = 'netbox_monitor'
    verbose_name = 'Monitor'
    description = 'Zabbix-style monitoring: items, triggers, problems, actions, maintenance'
    version = '3.0.0'
    base_url = 'monitor'          # -> /plugins/monitor/
    min_version = '4.4.0'
    # Chưa có tài khoản admin -> mọi trang chuyển tới /plugins/monitor/setup/ (firstrun.py)
    middleware = ['netbox_monitor.firstrun.FirstRunMiddleware']
    default_settings = {
        'history_days': 7,        # lịch sử thô (mỗi phút)
        'trend_days': 90,         # tổng hợp theo giờ
        'problem_days': 90,       # problem đã hồi phục
    }

    def ready(self):
        super().ready()
        from . import views, widgets  # noqa: F401  tab Monitoring (Device/VM/Site/...) + widget dashboard


config = MonitorConfig
