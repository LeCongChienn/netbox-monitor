from django import template

register = template.Library()

KINDS = (('device', 'Devices'), ('interface', 'Interfaces'), ('cable', 'Cables'), ('role', 'Device roles'),
         ('device type', 'Device types'))
ACTION_COLOR = {'created': 'green', 'updated': 'blue', 'deleted': 'red'}


@register.filter
def change_rows(counts):
    """{'device_created': 2, 'device_existing': 3, ...} -> hàng cho bảng thay đổi (bỏ loại không có gì)."""
    counts = counts or {}
    rows = []
    for kind, label in KINDS:
        r = {'label': label, 'created': counts.get(f'{kind}_created', 0), 'updated': counts.get(f'{kind}_updated', 0),
             'deleted': counts.get(f'{kind}_deleted', 0),
             'unchanged': counts.get(f'{kind}_unchanged', 0) + counts.get(f'{kind}_existing', 0)}
        if kind in ('device', 'interface', 'cable') or r['created'] or r['updated'] or r['deleted']:
            rows.append(r)
    return rows


@register.filter
def action_color(action):
    return ACTION_COLOR.get(action, 'secondary')


# Trạng thái mon_status / mon_link -> (nhãn, màu Tabler). Nhãn không có emoji (emoji chỉ dùng trong choice set
# của custom field để danh sách gốc NetBox có màu).
STATUS = {'ok': ('OK', 'green'), 'up': ('Up', 'green'), 'warning': ('Warning', 'yellow'), 'down': ('Down', 'red'),
          'unknown': ('Not monitored', 'secondary'), None: ('Not monitored', 'secondary'), '': ('—', 'secondary')}


@register.filter
def plain_label(label):
    """'🟢 OK' -> 'OK'."""
    label = str(label or '')
    return label.split(' ', 1)[1] if label[:1] and not label[:1].isascii() and ' ' in label else label


@register.inclusion_tag('netbox_monitor/inc/status_badge.html')
def status_badge(value, pulse=False):
    """Badge trạng thái thống nhất: chấm màu + nhãn."""
    label, color = STATUS.get(value, (str(value), 'secondary'))
    return {'label': label, 'color': color, 'pulse': pulse and value in ('down', 'warning')}


@register.filter
def by_severity_desc(rows):
    """Danh sách (value, label, color, count) theo SeverityChoices -> mức cao nhất trước (Disaster → Information)."""
    return list(reversed(list(rows or [])))
