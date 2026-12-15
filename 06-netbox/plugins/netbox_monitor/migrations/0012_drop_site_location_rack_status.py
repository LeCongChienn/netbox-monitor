# Bỏ giám sát cấp Site / Location / Rack: gỡ 3 loại này khỏi custom field mon_status / mon_message
# và xoá giá trị cũ đã ghi trên chúng (signal của NetBox không chạy trong migration nên phải tự xoá).
# Virtual chassis + Cluster vẫn giữ (gộp trạng thái các Device/VM thành viên).
from django.db import migrations

DROP = [('dcim', 'site'), ('dcim', 'location'), ('dcim', 'rack')]
FIELDS = ('mon_status', 'mon_message')


def forwards(apps, schema_editor):
    ContentType = apps.get_model('contenttypes', 'ContentType')
    CustomField = apps.get_model('extras', 'CustomField')
    ct_ids = [ct.pk for ct in ContentType.objects.filter(
        app_label='dcim', model__in=[m for _, m in DROP])]
    for cf in CustomField.objects.filter(name__in=FIELDS):
        cf.object_types.remove(*[ot for ot in cf.object_types.all() if ot.pk in ct_ids])
    for app_label, model in DROP:
        Model = apps.get_model(app_label, model)
        for obj in Model.objects.filter(custom_field_data__has_any_keys=list(FIELDS)).only('pk', 'custom_field_data'):
            data = dict(obj.custom_field_data or {})
            for f in FIELDS:
                data.pop(f, None)
            Model.objects.filter(pk=obj.pk).update(custom_field_data=data)


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_monitor', '0011_network_maps'),
    ]
    operations = [migrations.RunPython(forwards, migrations.RunPython.noop)]
