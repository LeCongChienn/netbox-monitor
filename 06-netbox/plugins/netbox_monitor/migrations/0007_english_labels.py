# Chuyển nhãn / thông số giám sát đã lưu trong DB sang thuật ngữ chuẩn tiếng Anh (NOC / Zabbix):
# nhãn custom field mon_*, choice set, tên trigger / template / hồ sơ, tiêu đề widget dashboard, problem đang mở.
# Chỉ đổi khi giá trị vẫn là bản tiếng Việt gốc (không ghi đè chỗ người dùng đã tự sửa). Không có thao tác ngược.
from django.db import migrations

CF_LABELS = {
    'mon_status': ('Trạng thái giám sát', 'Monitoring status'),
    'mon_speed': ('Tốc độ (Mbps)', 'Link speed (Mbps)'),
    'mon_message': ('Chi tiết giám sát', 'Monitoring details'),
    'mon_checked': ('Lần kiểm tra cuối', 'Last check'),
    'mon_method': ('Cách giám sát', 'Monitoring method'),
    'mon_ports': ('Cổng kiểm tra (TCP)', 'Monitored TCP ports'),
}
CF_DESC = {
    'mon_ports': ('Dùng khi Cách giám sát = tcp. Vd 22,80,10050', 'Dùng khi Monitoring method = tcp. Vd 22,80,10050'),
}
CHOICES = {
    'Link status': {'unknown': ('⚪ Chưa rõ', '⚪ Unknown')},
    'Monitoring status': {
        'warning': ('🟡 Cảnh báo', '🟡 Warning'),
        'down': ('🔴 Mất kết nối', '🔴 Down'),
        'unknown': ('⚪ Chưa giám sát', '⚪ Not monitored'),
    },
    'Monitoring method': {
        'auto': ('Auto (SNMP nếu có, không thì TCP)', 'Auto (SNMP, fallback to TCP)'),
        'snmp': ('SNMP v2c (chi tiết)', 'SNMP (full metrics)'),
        'tcp': ('TCP (chỉ sống/chết)', 'TCP (port check)'),
        'docker': ('Docker (container)', 'Docker (container API)'),
        'icmp': ('ICMP (chỉ ping)', 'ICMP (ping only)'),
    },
}
TRIGGERS = {
    'Host không phản hồi': 'Host is unreachable',
    'CPU cao ({value})': 'High CPU utilization ({value})',
    'CPU quá tải ({value})': 'CPU utilization is critically high ({value})',
    'RAM cao ({value})': 'High memory utilization ({value})',
    'Ổ {key} gần đầy ({value})': 'Disk {key}: space is low ({value})',
    'Ổ {key} sắp hết dung lượng ({value})': 'Disk {key}: space is critically low ({value})',
    'Ping mất gói {value}': 'High ICMP packet loss ({value})',
    'Ping phản hồi chậm ({value})': 'High ICMP response time ({value})',
    'Interface {key} có gói lỗi ({value}/phút)': 'Interface {key}: high error rate ({value})',
    'Băng thông vào {key} cao ({value})': 'Interface {key}: high inbound bandwidth usage ({value})',
    'Băng thông ra {key} cao ({value})': 'Interface {key}: high outbound bandwidth usage ({value})',
    'Cổng TCP {key} không phản hồi': 'TCP port {key} is down',
    'Nhiệt độ {key} cao ({value})': 'High temperature {key} ({value})',
    'Host vừa khởi động lại': 'Host has been restarted',
    'Chứng chỉ SSL hết hạn trong {value} ngày': 'SSL certificate expires in {value}',
    'Chứng chỉ SSL sắp hết hạn ({value} ngày)': 'SSL certificate expiring soon ({value})',
    'Trang web thiếu nội dung mong đợi': 'Web content check failed',
    'Web phản hồi chậm ({value})': 'Slow web response ({value})',
    'Web không truy cập được': 'Web service is unavailable',
}
TEMPLATES = {'Mặc định': 'Default'}
PROFILES = {'Mặc định': 'Default', 'Ví dụ: thiết bị mạng chỉ ping': 'Example: network devices (ICMP only)'}
WIDGET_TITLES = {
    'Monitor · Thiết bị (Device)': 'Monitor · Devices',
    'Monitor · Máy ảo / Container (VM)': 'Monitor · Virtual machines / Containers',
    'Monitor · Interface thiết bị': 'Monitor · Device interfaces',
    'Monitor · Interface máy ảo': 'Monitor · VM interfaces',
    'Monitor · Biểu đồ': 'Monitor · Graph',
}


def forwards(apps, schema_editor):
    CustomField = apps.get_model('extras', 'CustomField')
    ChoiceSet = apps.get_model('extras', 'CustomFieldChoiceSet')
    Dashboard = apps.get_model('extras', 'Dashboard')
    Trigger = apps.get_model('netbox_monitor', 'Trigger')
    Problem = apps.get_model('netbox_monitor', 'Problem')
    MonitorTemplate = apps.get_model('netbox_monitor', 'MonitorTemplate')
    MonitorProfile = apps.get_model('netbox_monitor', 'MonitorProfile')

    for name, (old, new) in CF_LABELS.items():
        CustomField.objects.filter(name=name, label=old).update(label=new)
    for name, (old, new) in CF_DESC.items():
        CustomField.objects.filter(name=name, description=old).update(description=new)

    for cs_name, mapping in CHOICES.items():
        cs = ChoiceSet.objects.filter(name=cs_name).first()
        if not cs or not cs.extra_choices:
            continue
        out = []
        for value, label in cs.extra_choices:
            old_new = mapping.get(value)
            out.append([value, old_new[1] if old_new and label == old_new[0] else label])
        if out != cs.extra_choices:
            cs.extra_choices = out
            cs.save()

    for old, new in TRIGGERS.items():
        Trigger.objects.filter(name=old).update(name=new)
        if '{' not in old:      # problem đang mở có tên không chứa biến -> đổi luôn
            Problem.objects.filter(name=old, resolved__isnull=True).update(name=new)
    for old, new in TEMPLATES.items():
        if not MonitorTemplate.objects.filter(name=new).exists():
            MonitorTemplate.objects.filter(name=old).update(name=new)
    for old, new in PROFILES.items():
        if not MonitorProfile.objects.filter(name=new).exists():
            MonitorProfile.objects.filter(name=old).update(name=new)

    for d in Dashboard.objects.all():
        changed = False
        for w in (d.config or {}).values():
            if w.get('title') in WIDGET_TITLES:
                w['title'] = WIDGET_TITLES[w['title']]
                changed = True
        if changed:
            d.save()


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_monitor', '0006_default_profiles'),
        ('extras', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]
