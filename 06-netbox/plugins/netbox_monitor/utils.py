# Hàm định dạng / so khớp item key dùng chung cho engine, view, template
import re

KEY_RE = re.compile(r'^([^\[]+)(?:\[(.*)\])?$')


def key_component(key):
    """'disk[/]' -> '/', 'cpu' -> ''"""
    m = KEY_RE.match(key or '')
    return (m.group(2) or '') if m else ''


def key_base(key):
    m = KEY_RE.match(key or '')
    return m.group(1) if m else key


def key_matches(pattern, key):
    """Khớp item key với mẫu của trigger; '*' khớp mọi chuỗi (ngoặc vuông là ký tự thường)."""
    if pattern == key:
        return True
    if '*' not in pattern:
        return False
    rx = '^' + re.escape(pattern).replace(r'\*', '.*') + '$'
    return re.match(rx, key) is not None


def fmt_duration(seconds):
    seconds = int(seconds or 0)
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f'{d}d {h}h {m}m' if d else f'{h}h {m}m'


def fmt_value(value, units=''):
    if value is None:
        return '—'
    if units == 'state':
        return 'Up' if value >= 1 else 'Down'
    if units == 'uptime':
        return fmt_duration(value)
    if units == 'bps':
        for unit, div in (('Gbps', 1e9), ('Mbps', 1e6), ('Kbps', 1e3)):
            if abs(value) >= div:
                return f'{value / div:.2f} {unit}'
        return f'{value:.0f} bps'
    if units == '%':
        return f'{value:.1f}%' if abs(value) < 10 and value != int(value) else f'{value:.0f}%'
    if units == 'ms':
        return f'{value:.1f} ms'
    if float(value).is_integer():
        text = f'{int(value)}'
    else:
        text = f'{value:.2f}'
    return f'{text} {units}'.strip()
