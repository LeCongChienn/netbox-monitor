# Kết nối Zabbix trên giao diện (thay biến ZABBIX_* trong .env) + custom field zabbix_hostid + tag zabbix-import
import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models

CF_TYPES = ('dcim.device', 'virtualization.virtualmachine')


def object_type(apps, label):
    ContentType = apps.get_model('contenttypes', 'ContentType')
    ObjectType = apps.get_model('core', 'ObjectType')
    app_label, model = label.split('.')
    ct, _ = ContentType.objects.get_or_create(app_label=app_label, model=model)
    ot = ObjectType.objects.filter(pk=ct.pk).first()
    if ot is None:
        ot = ObjectType(contenttype_ptr=ct, app_label=app_label, model=model, public=True, features=[])
        ot.save_base(raw=True)
    return ot


def seed(apps, schema_editor):
    CustomField = apps.get_model('extras', 'CustomField')
    Tag = apps.get_model('extras', 'Tag')
    cf, created = CustomField.objects.get_or_create(name='zabbix_hostid', defaults={
        'type': 'text', 'label': 'Zabbix host ID', 'group_name': 'Zabbix', 'weight': 100, 'required': False,
        'filter_logic': 'exact', 'search_weight': 0, 'ui_visible': 'if-set', 'ui_editable': 'hidden',
        'description': 'hostid của host tương ứng trên Zabbix (Zabbix import ghi, dùng để nhận lại host lần sau)'})
    if created:
        cf.object_types.set([object_type(apps, t) for t in CF_TYPES])
    Tag.objects.get_or_create(slug='zabbix-import', defaults={
        'name': 'zabbix-import', 'color': 'd32f2f', 'description': 'Tạo / cập nhật bởi Zabbix import'})


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_monitor', '0015_clear_batch'),
        ('extras', '0001_initial'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='ZabbixSettings',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('enabled', models.BooleanField(default=False, verbose_name='enabled')),
                ('url', models.CharField(blank=True, max_length=300, verbose_name='API URL')),
                ('web_url', models.CharField(blank=True, max_length=300, verbose_name='web URL')),
                ('token', models.TextField(blank=True, verbose_name='API token')),
                ('verify_tls', models.BooleanField(default=True, verbose_name='verify TLS certificate')),
                ('timeout', models.PositiveSmallIntegerField(default=20, verbose_name='timeout (s)')),
                ('pull_problems', models.BooleanField(default=True, verbose_name='pull problems')),
                ('last_test', models.DateTimeField(blank=True, null=True, verbose_name='last test')),
                ('last_version', models.CharField(blank=True, max_length=30, verbose_name='Zabbix version')),
                ('last_error', models.TextField(blank=True, verbose_name='last error')),
                ('updated', models.DateTimeField(auto_now=True, verbose_name='updated')),
                ('updated_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL,
                                                 related_name='+', to=settings.AUTH_USER_MODEL)),
            ],
            options={'verbose_name': 'Zabbix settings', 'verbose_name_plural': 'Zabbix settings'},
        ),
        migrations.RunPython(seed, migrations.RunPython.noop),
    ]
