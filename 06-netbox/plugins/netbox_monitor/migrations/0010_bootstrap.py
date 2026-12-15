# Bootstrap: mọi thứ plugin cần mà trước đây được tạo tay trên NetBox của lab -> cài plugin vào NetBox thật là có đủ.
#   - Choice set + 14 custom field mon_* (Device/VM/Interface/Cable/Site/...), đúng nhãn / hiển thị như 0007, 0008
#   - Tag: monitor, no-monitor, zabbix, monitor-ssh, inventory-ssh, maintenance, discover, discovered
#   - Contact role "On-call" (nhận cảnh báo)
#   - SSH credential "NetBox monitor key" (file khoá id_ed25519 mount ở /run/secrets/monitor-ssh, user nbmon)
#   - Tag job mẫu: monitor (theo hồ sơ), monitor-ssh (SSH), inventory-ssh (thu thập cấu hình), maintenance (im lặng)
# Chỉ TẠO khi chưa có (get_or_create), không ghi đè thứ admin đã sửa. Riêng choice set "Monitoring method" được thêm
# lựa chọn "ssh"; mon_method / mon_ports bỏ giá trị mặc định (tcp / 22) để máy mới đi theo tag job / hồ sơ,
# không bị ghim "tcp" ngay khi tạo.
from django.db import migrations

CHOICE_SETS = {
    'Link status': [['up', '🟢 Up'], ['down', '🔴 Down'], ['unknown', '⚪ Unknown']],
    'Monitoring method': [['auto', 'Auto (SNMP, fallback to TCP)'], ['snmp', 'SNMP (full metrics)'],
                          ['tcp', 'TCP (port check)'], ['docker', 'Docker (container API)'],
                          ['icmp', 'ICMP (ping only)'], ['ssh', 'SSH (agentless, port 22 only)']],
    'Monitoring status': [['ok', '🟢 OK'], ['warning', '🟡 Warning'], ['down', '🔴 Down'],
                          ['unknown', '⚪ Not monitored']],
}

HOSTS = ['dcim.device', 'virtualization.virtualmachine']
# Site / Location / Rack không còn trạng thái giám sát riêng (xem 0012) -> chỉ nhóm "thiết bị gộp"
GROUPS = ['dcim.virtualchassis', 'virtualization.cluster']

# name: (type, label, weight, object types, choice set, ui_visible, ui_editable, description)
FIELDS = {
    'mon_link': ('select', 'Link', 100, ['dcim.cable', 'dcim.interface', 'virtualization.vminterface'],
                 'Link status', 'always', 'no', 'Interface: trạng thái qua SNMP/SSH · Cable: suy từ 2 đầu interface'),
    'mon_status': ('select', 'Monitoring status', 100, HOSTS + GROUPS, 'Monitoring status', 'always', 'no',
                   'Do script HealthCheck cập nhật (nhóm: trạng thái xấu nhất bên trong)'),
    'mon_speed': ('integer', 'Link speed (Mbps)', 105, ['dcim.interface', 'virtualization.vminterface'], None,
                  'hidden', 'no', ''),
    'mon_message': ('text', 'Monitoring details', 110, ['dcim.cable'] + HOSTS + GROUPS, None, 'hidden', 'no', ''),
    'mon_uptime': ('text', 'Uptime', 115, HOSTS, None, 'hidden', 'no', ''),
    'mon_cpu': ('integer', 'CPU (%)', 116, HOSTS, None, 'hidden', 'no', ''),
    'mon_mem': ('integer', 'RAM (%)', 117, HOSTS, None, 'hidden', 'no', ''),
    'mon_disk': ('integer', 'Disk (%)', 118, HOSTS, None, 'hidden', 'no', ''),
    'mon_ifaces': ('text', 'Interface up', 119, HOSTS, None, 'hidden', 'no', ''),
    'mon_checked': ('datetime', 'Last check', 120, HOSTS, None, 'hidden', 'no', ''),
    'mon_method': ('select', 'Monitoring method', 130, HOSTS, 'Monitoring method', 'if-set', 'yes',
                   'Để trống = theo tag job / hồ sơ giám sát. ssh: chỉ cần cổng 22 · snmp: chi tiết · tcp: kiểm tra cổng'),
    'mon_ports': ('text', 'Monitored TCP ports', 131, HOSTS, None, 'if-set', 'yes',
                  'Dùng khi Monitoring method = tcp. Vd 22,80,10050'),
    'mon_address': ('text', 'Monitor address', 132, HOSTS, None, 'if-set', 'yes',
                    'Địa chỉ kiểm tra thay cho Primary IP (vd. container chỉ tới được qua cổng publish)'),
    'mon_snmp_community': ('text', 'SNMP community', 132, HOSTS, None, 'hidden', 'hidden',
                           'Không dùng nữa: dùng SNMP credential (secret chỉ ghi qua API)'),
}

TAGS = {
    'monitor': ('4caf50', 'Bật giám sát (HealthCheck) theo hồ sơ giám sát khớp đầu tiên'),
    'no-monitor': ('9e9e9e', 'Không bao giờ giám sát đối tượng này (kể cả khi khớp hồ sơ / tag job)'),
    'zabbix': ('d63939', 'Đồng bộ host này sang Zabbix (script "Zabbix: đồng bộ host")'),
    'monitor-ssh': ('009688', 'Giám sát qua SSH (chỉ cần cổng 22): uptime, CPU, RAM, disk, interface'),
    'inventory-ssh': ('3f51b5', 'Thu thập cấu hình qua SSH và cập nhật NetBox (OS, vCPU/RAM/disk, interface, MAC, IP)'),
    'maintenance': ('ff9800', 'Bảo trì: im cảnh báo cho đến khi gỡ tag'),
    'discover': ('2196f3', 'Prefix được script Discovery: quét mạng quét định kỳ'),
    'discovered': ('2196f3', 'Tạo tự động bởi script Discovery: quét mạng'),
}


def object_type(apps, label):
    """ObjectType (core) cho app.model; tạo nếu DB mới chưa có (post_migrate của core sẽ điền features)."""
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
    ChoiceSet = apps.get_model('extras', 'CustomFieldChoiceSet')
    CustomField = apps.get_model('extras', 'CustomField')
    Tag = apps.get_model('extras', 'Tag')
    ContactRole = apps.get_model('tenancy', 'ContactRole')
    SshCredential = apps.get_model('netbox_monitor', 'SshCredential')
    TagJob = apps.get_model('netbox_monitor', 'TagJob')

    sets = {}
    for name, choices in CHOICE_SETS.items():
        cs, created = ChoiceSet.objects.get_or_create(name=name, defaults={
            'extra_choices': choices, 'order_alphabetically': False})
        if not created:
            have = {c[0] for c in cs.extra_choices or []}
            missing = [c for c in choices if c[0] not in have]
            if missing:
                cs.extra_choices = list(cs.extra_choices or []) + missing
                cs.save()
        sets[name] = cs

    for name, (ftype, label, weight, types, cset, visible, editable, desc) in FIELDS.items():
        cf, created = CustomField.objects.get_or_create(name=name, defaults={
            'type': ftype, 'label': label, 'group_name': 'Monitoring', 'description': desc, 'weight': weight,
            'required': False, 'filter_logic': 'loose', 'search_weight': 1000, 'ui_visible': visible,
            'ui_editable': editable, 'choice_set': sets.get(cset) if cset else None})
        if created:
            cf.object_types.set([object_type(apps, t) for t in types])
        elif name in ('mon_method', 'mon_ports') and cf.default is not None:
            cf.default = None
            cf.description = desc
            cf.save()

    for slug, (color, desc) in TAGS.items():
        Tag.objects.get_or_create(slug=slug, defaults={'name': slug, 'color': color, 'description': desc})

    ContactRole.objects.get_or_create(slug='on-call', defaults={
        'name': 'On-call', 'description': 'Nhận cảnh báo từ HealthCheck (email / Telegram / webhook)'})

    cred, _ = SshCredential.objects.get_or_create(name='NetBox monitor key', defaults={
        'username': 'nbmon', 'auth_type': 'key_file', 'key_file': 'id_ed25519', 'port': 22, 'timeout': 8,
        'description': 'Khoá riêng của NetBox (06-netbox/secrets/ssh). Trên máy đích: tạo user nbmon, '
                       'dán khoá công khai vào authorized_keys'})

    jobs = [
        ('monitor', 'monitor', {'description': 'Giám sát theo hồ sơ giám sát khớp đầu tiên (SNMP/TCP/ping...)'}),
        ('monitor-ssh', 'monitor', {'method': 'ssh', 'ssh_credential': cred,
                                    'description': 'Giám sát qua SSH bằng khoá của NetBox - chỉ cần cổng 22'}),
        ('inventory-ssh', 'inventory', {'ssh_credential': cred, 'interval': 360,
                                        'description': 'Thu thập cấu hình qua SSH mỗi 6 giờ, cập nhật NetBox'}),
        ('maintenance', 'maintenance', {'maintenance_mode': 'no_alert',
                                        'description': 'Không gửi cảnh báo cho máy đang gắn tag này'}),
    ]
    for slug, job_type, extra in jobs:
        tag = Tag.objects.get(slug=slug)
        TagJob.objects.get_or_create(tag=tag, defaults={'job_type': job_type, 'enabled': True,
                                                        'object_kind': 'any', **extra})


class Migration(migrations.Migration):
    dependencies = [
        ('netbox_monitor', '0009_ssh_tagjobs'),
        ('extras', '0145_taggeditem_object_id_bigint'),
        # bản mới nhất của NetBox 4.7: ObjectType (public, features), ContactRole... đã ở dạng cuối
        ('core', '0026_populate_job_execution_time'),
        ('contenttypes', '0002_remove_content_type_name'),
        ('tenancy', '0027_fix_ltree_cascade_triggers'),
        ('dcim', '0251_fix_ltree_cascade_triggers'),
        ('virtualization', '0060_consolidate_unique_constraints'),
    ]

    operations = [
        migrations.RunPython(seed, migrations.RunPython.noop),
    ]
