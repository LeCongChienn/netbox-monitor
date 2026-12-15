# Dữ liệu ban đầu cho cơ chế ánh xạ:
#   - SNMP credential "Lab v2c" lấy community từ MON_SNMP_COMMUNITY (giữ đúng hành vi cũ)
#   - Hồ sơ "Mặc định" (ưu tiên thấp nhất, KHÔNG tự đưa vào): host gắn tag monitor dùng SNMP credential trên
#   - Hồ sơ ví dụ (đang TẮT) để tham khảo cách tự đưa cả nhóm thiết bị vào giám sát
#   - Tag "no-monitor" (loại trừ) + lựa chọn "icmp" cho custom field mon_method
import os

from django.db import migrations


def seed(apps, schema_editor):
    SnmpCredential = apps.get_model('netbox_monitor', 'SnmpCredential')
    MonitorProfile = apps.get_model('netbox_monitor', 'MonitorProfile')
    Tag = apps.get_model('extras', 'Tag')
    ChoiceSet = apps.get_model('extras', 'CustomFieldChoiceSet')
    DeviceRole = apps.get_model('dcim', 'DeviceRole')

    cred, _ = SnmpCredential.objects.get_or_create(name='Lab v2c', defaults={
        'version': '2c', 'community': os.environ.get('MON_SNMP_COMMUNITY', 'lab-ro'),
        'description': 'Community read-only của lab (từ MON_SNMP_COMMUNITY)'})

    MonitorProfile.objects.get_or_create(name='Mặc định', defaults={
        'weight': 1000, 'enabled': True, 'auto_enroll': False, 'method': 'auto', 'credential': cred,
        'description': 'Host gắn tag monitor không khớp hồ sơ nào khác: thử SNMP (Lab v2c), không được thì TCP'})

    example, created = MonitorProfile.objects.get_or_create(name='Ví dụ: thiết bị mạng chỉ ping', defaults={
        'weight': 50, 'enabled': False, 'auto_enroll': True, 'object_kind': 'device', 'method': 'icmp',
        'description': 'Đang tắt. Bật lên để tự giám sát (ping) mọi Device có role chọn bên dưới, không cần tag'})
    if created:
        roles = DeviceRole.objects.filter(slug__in=['upstream-gateway', 'router', 'switch', 'firewall'])
        example.roles.set(roles)

    Tag.objects.get_or_create(slug='no-monitor', defaults={
        'name': 'no-monitor', 'color': '9e9e9e',
        'description': 'Không bao giờ giám sát đối tượng này (kể cả khi khớp hồ sơ tự đưa vào)'})

    cs = ChoiceSet.objects.filter(name='Monitoring method').first()
    if cs:
        values = [c[0] for c in cs.extra_choices or []]
        if 'icmp' not in values:
            cs.extra_choices = list(cs.extra_choices or []) + [['icmp', 'ICMP (chỉ ping)']]
            cs.save()


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_monitor', '0005_profiles_credentials'),
        ('extras', '0001_initial'),
        ('dcim', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(seed, migrations.RunPython.noop),
    ]
