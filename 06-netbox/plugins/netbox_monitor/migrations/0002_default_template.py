# Dữ liệu mặc định: template "Mặc định" (áp cho mọi host) với bộ trigger giống Zabbix + action email On-call.
# Ngưỡng lấy theo biến môi trường cũ của HealthCheck (MON_CPU_WARN / MON_MEM_WARN / MON_DISK_WARN) nếu có.
import os

from django.db import migrations

CPU = float(os.environ.get('MON_CPU_WARN', '85'))
MEM = float(os.environ.get('MON_MEM_WARN', '90'))
DISK = float(os.environ.get('MON_DISK_WARN', '90'))

# (tên, item key, toán tử, ngưỡng, phút, ngưỡng hồi phục, mức độ)
TRIGGERS = [
    ('Host không phản hồi', 'available', 'eq', 0, 0, None, 'high'),
    ('Cổng TCP {key} không phản hồi', 'tcp.port[*]', 'eq', 0, 0, None, 'average'),
    ('Ping mất gói {value}', 'icmp.loss', 'gt', 20, 5, None, 'warning'),
    ('Ping phản hồi chậm ({value})', 'icmp.rtt', 'gt', 150, 5, None, 'warning'),
    ('CPU cao ({value})', 'cpu', 'gt', CPU, 5, CPU - 10, 'warning'),
    ('CPU quá tải ({value})', 'cpu', 'gt', 95, 10, None, 'high'),
    ('RAM cao ({value})', 'mem', 'gt', MEM, 5, None, 'average'),
    ('Ổ {key} gần đầy ({value})', 'disk[*]', 'gt', DISK, 0, None, 'average'),
    ('Ổ {key} sắp hết dung lượng ({value})', 'disk[*]', 'gt', 97, 0, None, 'high'),
    ('Interface {key} down', 'if.status[*]', 'eq', 0, 0, None, 'average'),
    ('Băng thông vào {key} cao ({value})', 'if.in_util[*]', 'gt', 90, 5, None, 'warning'),
    ('Băng thông ra {key} cao ({value})', 'if.out_util[*]', 'gt', 90, 5, None, 'warning'),
    ('Interface {key} có gói lỗi ({value}/phút)', 'if.errors[*]', 'gt', 10, 5, None, 'warning'),
    ('Nhiệt độ {key} cao ({value})', 'temp[*]', 'gt', 75, 2, 70, 'high'),
    ('Container unhealthy', 'docker.health', 'eq', 0, 0, None, 'average'),
    ('Host vừa khởi động lại', 'uptime', 'lt', 600, 0, None, 'info'),
]


def seed(apps, schema_editor):
    MonitorTemplate = apps.get_model('netbox_monitor', 'MonitorTemplate')
    Trigger = apps.get_model('netbox_monitor', 'Trigger')
    Action = apps.get_model('netbox_monitor', 'Action')
    ContactRole = apps.get_model('tenancy', 'ContactRole')

    tpl, created = MonitorTemplate.objects.get_or_create(
        name='Mặc định', defaults={
            'apply_to_all': True,
            'description': 'Bộ trigger cơ bản cho mọi host (sửa / tắt từng trigger tuỳ ý)',
        })
    if created:
        for name, key, op, th, dur, rec, sev in TRIGGERS:
            Trigger.objects.create(template=tpl, name=name, item_key=key, operator=op, threshold=th, duration=dur,
                                   recovery_threshold=rec, severity=sev, enabled=True)

    role = ContactRole.objects.filter(slug='on-call').first()
    Action.objects.get_or_create(name='Email On-call', defaults={
        'enabled': True, 'min_severity': 'warning', 'notify_recovery': True, 'repeat_minutes': 0,
        'contact_role': role,
        'description': 'Gửi email cho contact vai trò On-call của host (hoặc rack/site/cluster cha)',
    })


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_monitor', '0001_initial'),
        ('tenancy', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(seed, migrations.RunPython.noop),
    ]
