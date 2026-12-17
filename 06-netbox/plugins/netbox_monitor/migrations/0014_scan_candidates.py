# Scan gộp: máy mới chờ duyệt / đánh dấu bên ngoài + tag "managed" / "external" cho IP Range dùng chung dải mạng
import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models

TAGS = (
    ('managed', 'managed', '4caf50', 'IP Range: dải IP của hệ thống mình -> Scan coi máy mới trong dải là "Ours" '
                                     'và được dùng mật khẩu SSH / SNMP v2c'),
    ('external', 'external', '9e9e9e', 'IP Range: dải IP của hệ thống bên ngoài -> Scan bỏ qua, không gửi credential'),
)


def add_tags(apps, schema_editor):
    Tag = apps.get_model('extras', 'Tag')
    for slug, name, color, desc in TAGS:
        if not Tag.objects.filter(slug=slug).exists() and not Tag.objects.filter(name=name).exists():
            Tag.objects.create(slug=slug, name=name, color=color, description=desc)


class Migration(migrations.Migration):

    dependencies = [
        ('dcim', '0251_fix_ltree_cascade_triggers'),
        ('extras', '0145_taggeditem_object_id_bigint'),
        ('ipam', '0097_merge_ipaddress_host_index_and_multi_protocol_services'),
        ('virtualization', '0060_consolidate_unique_constraints'),
        ('netbox_monitor', '0013_inventory_sync'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='ScanCandidate',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('address', models.GenericIPAddressField(unique=True, verbose_name='address')),
                ('category', models.CharField(choices=[('ours', 'Ours (new)'), ('unknown', 'Unknown')], default='unknown', max_length=10, verbose_name='category')),
                ('reason', models.CharField(blank=True, max_length=300, verbose_name='reason')),
                ('status', models.CharField(choices=[('pending', 'Waiting for review'), ('external', 'External')], default='pending', max_length=10, verbose_name='status')),
                ('name', models.CharField(blank=True, max_length=64, verbose_name='suggested name')),
                ('kind', models.CharField(choices=[('device', 'Device'), ('vm', 'Virtual machine')], default='device', max_length=6, verbose_name='suggested type')),
                ('info', models.JSONField(blank=True, default=dict, verbose_name='scan data')),
                ('host_key', models.CharField(blank=True, max_length=100, verbose_name='SSH host key')),
                ('first_seen', models.DateTimeField(auto_now_add=True, verbose_name='first seen')),
                ('last_seen', models.DateTimeField(blank=True, null=True, verbose_name='last seen')),
                ('decided', models.DateTimeField(blank=True, null=True, verbose_name='decided')),
                ('cluster', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='virtualization.cluster')),
                ('decided_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
                ('prefix', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='ipam.prefix')),
                ('site', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='dcim.site')),
            ],
            options={
                'verbose_name': 'scan candidate',
                'verbose_name_plural': 'scan candidates',
                'ordering': ('category', 'address'),
            },
        ),
        migrations.RunPython(add_tags, migrations.RunPython.noop),
    ]
