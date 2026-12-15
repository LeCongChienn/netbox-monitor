# Danh sách đối tượng được giám sát, dùng chung cho menu (navigation.py) và trang tổng quan (views.py).
from urllib.parse import urlencode

# Trạng thái của custom field mon_status / mon_link (giống choice set trong NetBox)
STATUS_CHOICES = [
    ('ok', '🟢 OK', 'success'),
    ('warning', '🟡 Warning', 'warning'),
    ('down', '🔴 Down', 'danger'),
    ('unknown', '⚪ Not monitored', 'secondary'),
]
LINK_CHOICES = [
    ('up', '🟢 Up', 'success'),
    ('down', '🔴 Down', 'danger'),
    ('unknown', '⚪ Unknown', 'secondary'),
]

# key, nhãn, app.model, đường dẫn danh sách, custom field trạng thái, bộ lọc "đang được giám sát", nhóm
TARGETS = [
    # "đang giám sát" = HealthCheck đã ghi trạng thái thật (gồm tag monitor, tag job Monitor, hồ sơ tự đưa vào)
    dict(key='device', label='Devices', model='dcim.device', path='/dcim/devices/',
         field='mon_status', base={'cf_mon_status': ['ok', 'warning', 'down']}, group='Hosts'),
    dict(key='vm', label='Virtual machines / Containers', model='virtualization.virtualmachine',
         path='/virtualization/virtual-machines/', field='mon_status',
         base={'cf_mon_status': ['ok', 'warning', 'down']}, group='Hosts'),
    dict(key='interface', label='Device interfaces', model='dcim.interface', path='/dcim/interfaces/',
         field='mon_link', base={'cf_mon_link__empty': 'false'}, group='Links'),
    dict(key='vminterface', label='VM interfaces', model='virtualization.vminterface',
         path='/virtualization/interfaces/', field='mon_link', base={'cf_mon_link__empty': 'false'}, group='Links'),
    dict(key='cable', label='Cable', model='dcim.cable', path='/dcim/cables/',
         field='mon_link', base={'cf_mon_link__empty': 'false'}, group='Links'),
    # Virtual chassis = nhiều switch vật lý gộp thành 1 (stack) - KHÁC Virtual machine. Site/Location/Rack đã bỏ (0012).
    dict(key='vc', label='Virtual chassis', model='dcim.virtualchassis', path='/dcim/virtual-chassis/',
         field='mon_status', base={'cf_mon_status__empty': 'false'}, group='Infrastructure'),
    dict(key='cluster', label='Cluster', model='virtualization.cluster', path='/virtualization/clusters/',
         field='mon_status', base={'cf_mon_status__empty': 'false'}, group='Infrastructure'),
]


def bad_values(target):
    """Giá trị coi là "có vấn đề": warning/down với mon_status, down với mon_link."""
    return ['down'] if target['field'] == 'mon_link' else ['warning', 'down']


def choices(target):
    return LINK_CHOICES if target['field'] == 'mon_link' else STATUS_CHOICES


def list_url(target, value=None, problems=False):
    """URL danh sách đã lọc. value = một trạng thái; problems=True = chỉ các trạng thái xấu."""
    key = f"cf_{target['field']}"
    params = []
    for k, v in target['base'].items():
        if k == key and (value or problems):              # lọc theo trạng thái cụ thể thay cho bộ lọc nền
            continue
        params += [(k, x) for x in v] if isinstance(v, (list, tuple)) else [(k, v)]
    if value:
        params.append((key, value))
    elif problems:
        params += [(key, v) for v in bad_values(target)]
    return f"{target['path']}?{urlencode(params)}"


def view_perm(target):
    app, model = target['model'].split('.')
    return f'{app}.view_{model}'
