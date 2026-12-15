# Bỏ hiển thị trùng lặp: các custom field mon_* đang hiện ở panel "Monitoring" trên trang Device/VM/Interface
# trùng với tab Monitoring (CPU/RAM/Disk/Uptime/Interface/Last check/Details lấy từ Item), với trường gốc của
# NetBox (mon_speed ~ Interface.speed) hoặc với Hồ sơ giám sát / SNMP credential (method/ports/address/community).
# Giá trị vẫn được HealthCheck ghi để lọc danh sách (cf_mon_*), chỉ đổi cách hiển thị.
# Giữ hiển thị: mon_status, mon_link (một dòng trạng thái tóm tắt, cột lọc ở danh sách).
from django.db import migrations

# name -> (ui_visible, ui_editable)
VISIBILITY = {
    # Số liệu: đã có ở tab Monitoring / Latest data
    'mon_message': ('hidden', 'no'),
    'mon_uptime': ('hidden', 'no'),
    'mon_cpu': ('hidden', 'no'),
    'mon_mem': ('hidden', 'no'),
    'mon_disk': ('hidden', 'no'),
    'mon_ifaces': ('hidden', 'no'),
    'mon_checked': ('hidden', 'no'),
    # Trùng trường gốc Interface.speed (Discovery đã ghi speed thật)
    'mon_speed': ('hidden', 'no'),
    # Cấu hình riêng từng máy: chỉ hiện khi có ghi đè, còn lại theo Hồ sơ giám sát
    'mon_method': ('if-set', 'yes'),
    'mon_ports': ('if-set', 'yes'),
    'mon_address': ('if-set', 'yes'),
    # Bí mật dạng chữ thường -> không hiện, không sửa trên form; dùng SNMP credential (secret chỉ ghi qua API)
    'mon_snmp_community': ('hidden', 'hidden'),
}
OLD = {name: ('always', 'yes' if name in ('mon_method', 'mon_ports', 'mon_address', 'mon_snmp_community') else 'no')
       for name in VISIBILITY}


def _apply(apps, mapping):
    CustomField = apps.get_model('extras', 'CustomField')
    for name, (visible, editable) in mapping.items():
        CustomField.objects.filter(name=name).update(ui_visible=visible, ui_editable=editable)


def forwards(apps, schema_editor):
    _apply(apps, VISIBILITY)


def backwards(apps, schema_editor):
    _apply(apps, OLD)


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_monitor', '0007_english_labels'),
        ('extras', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(forwards, backwards),
    ]
