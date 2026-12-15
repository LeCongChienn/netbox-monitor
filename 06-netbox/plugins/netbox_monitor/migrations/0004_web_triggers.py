# Thêm trigger cho Web check vào template "Mặc định" + tạo tag "zabbix" (đánh dấu host cần đồng bộ sang Zabbix).
from django.db import migrations

# (tên, item key, toán tử, ngưỡng, phút, ngưỡng hồi phục, mức độ)
WEB_TRIGGERS = [
    ('Web không truy cập được', 'web.up', 'eq', 0, 0, None, 'high'),
    ('Web phản hồi chậm ({value})', 'web.time', 'gt', 3000, 5, None, 'warning'),
    ('Trang web thiếu nội dung mong đợi', 'web.match', 'eq', 0, 0, None, 'average'),
    ('Chứng chỉ SSL sắp hết hạn ({value} ngày)', 'web.cert_days', 'lt', 14, 0, None, 'warning'),
    ('Chứng chỉ SSL hết hạn trong {value} ngày', 'web.cert_days', 'lt', 3, 0, None, 'high'),
]


def seed(apps, schema_editor):
    MonitorTemplate = apps.get_model('netbox_monitor', 'MonitorTemplate')
    Trigger = apps.get_model('netbox_monitor', 'Trigger')
    Tag = apps.get_model('extras', 'Tag')

    tpl = MonitorTemplate.objects.filter(name='Mặc định').first()
    if tpl:
        for name, key, op, th, dur, rec, sev in WEB_TRIGGERS:
            Trigger.objects.get_or_create(template=tpl, item_key=key, threshold=th, defaults={
                'name': name, 'operator': op, 'duration': dur, 'recovery_threshold': rec, 'severity': sev,
                'enabled': True})

    Tag.objects.get_or_create(slug='zabbix', defaults={
        'name': 'zabbix', 'color': 'd63939',
        'description': 'Đồng bộ host này sang Zabbix (script "Zabbix: đồng bộ host")'})


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_monitor', '0003_webcheck_channels'),
        ('extras', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(seed, migrations.RunPython.noop),
    ]
