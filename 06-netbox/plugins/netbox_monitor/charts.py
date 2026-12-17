"""Vẽ biểu đồ SVG phía server (không cần thư viện JS / CDN, chạy offline trong lab)."""
from datetime import timedelta

from django.utils import timezone
from django.utils.html import escape
from django.utils.safestring import mark_safe

from .models import History, Trend
from .utils import fmt_value

# Khoảng thời gian -> (timedelta, dùng trend theo giờ?)
PERIODS = {
    '1h': (timedelta(hours=1), False),
    '6h': (timedelta(hours=6), False),
    '24h': (timedelta(hours=24), False),
    '7d': (timedelta(days=7), True),     # theo giờ (168 điểm) thay vì ~10 000 điểm thô
    '30d': (timedelta(days=30), True),
    '90d': (timedelta(days=90), True),
}


def series(item, period='24h'):
    """Trả về (points, band): points = [(datetime, value)], band = [(datetime, min, max)] khi dùng trend."""
    delta, use_trend = PERIODS.get(period, PERIODS['24h'])
    since = timezone.now() - delta
    if use_trend:
        rows = list(Trend.objects.filter(item=item, clock__gte=since).order_by('clock')
                    .values_list('clock', 'value_min', 'value_max', 'value_sum', 'num'))
        points = [(c, s / n) for c, mn, mx, s, n in rows if n]
        band = [(c, mn, mx) for c, mn, mx, s, n in rows if n]
        return points, band
    rows = list(History.objects.filter(item=item, clock__gte=since).order_by('clock').values_list('clock', 'value'))
    # quá nhiều điểm (7 ngày ~ 10k) -> gộp bớt cho nhẹ trình duyệt
    if len(rows) > 1500:
        step = len(rows) // 1000 + 1
        rows = [(rows[i][0], sum(v for _, v in rows[i:i + step]) / len(rows[i:i + step]))
                for i in range(0, len(rows), step)]
    return rows, []


def _nice_max(v):
    if v <= 0:
        return 1
    for m in (1, 2, 2.5, 5, 10):
        mag = 10 ** (len(str(int(v))) - 1) if v >= 1 else 10 ** -1
        if v <= m * mag:
            return m * mag
    return v


def line_chart(points, band=None, units='', width=900, height=260, period='24h', thresholds=None):
    pad_l, pad_r, pad_t, pad_b = 70, 15, 15, 30
    w, h = width - pad_l - pad_r, height - pad_t - pad_b
    now = timezone.now()
    t0 = now - PERIODS.get(period, PERIODS['24h'])[0]
    span = (now - t0).total_seconds()
    if units in ('%',):
        vmax = 100
    elif units == 'state':
        vmax = 1.2
    else:
        vals = [v for _, v in points] + [mx for _, _, mx in (band or [])] + [t for t, _ in (thresholds or [])]
        vmax = _nice_max(max(vals) * 1.1) if vals else 1
    vmin = 0

    def x(t):
        return pad_l + (t - t0).total_seconds() / span * w

    def y(v):
        return pad_t + h - (v - vmin) / (vmax - vmin) * h

    out = [f'<svg viewBox="0 0 {width} {height}" width="100%" preserveAspectRatio="none" '
           f'class="nbm-chart" xmlns="http://www.w3.org/2000/svg" style="font-size:11px">']
    # lưới ngang + nhãn trục y
    for i in range(5):
        v = vmin + (vmax - vmin) * i / 4
        yy = y(v)
        out.append(f'<line x1="{pad_l}" x2="{pad_l + w}" y1="{yy:.1f}" y2="{yy:.1f}" stroke="currentColor" '
                   f'stroke-opacity="0.12"/>')
        label = ('Up' if v >= 1 else 'Down' if v == 0 else '') if units == 'state' else fmt_value(v, units)
        out.append(f'<text x="{pad_l - 6}" y="{yy + 4:.1f}" text-anchor="end" fill="currentColor" '
                   f'fill-opacity="0.7">{escape(label)}</text>')
    # nhãn trục thời gian
    for i in range(7):
        t = t0 + (now - t0) * i / 6
        lt = timezone.localtime(t)
        fmt = '%H:%M' if span <= 86400 else '%d/%m %H:%M' if span <= 7 * 86400 else '%d/%m'
        out.append(f'<text x="{x(t):.1f}" y="{height - 8}" text-anchor="middle" fill="currentColor" '
                   f'fill-opacity="0.7">{lt.strftime(fmt)}</text>')
    # ngưỡng trigger
    for th, color in (thresholds or []):
        if vmin <= th <= vmax:
            out.append(f'<line x1="{pad_l}" x2="{pad_l + w}" y1="{y(th):.1f}" y2="{y(th):.1f}" stroke="{color}" '
                       f'stroke-dasharray="6 4" stroke-width="1.2"/>')
    # dải min/max (trend)
    if band:
        top = ' '.join(f'{x(t):.1f},{y(mx):.1f}' for t, _, mx in band)
        bottom = ' '.join(f'{x(t):.1f},{y(mn):.1f}' for t, mn, _ in reversed(band))
        out.append(f'<polygon points="{top} {bottom}" fill="#206bc4" fill-opacity="0.15" stroke="none"/>')
    # đường giá trị: tách đoạn khi mất dữ liệu > 3 khoảng
    if points:
        gap = max(180, span / 400) if not band else 3 * 3600
        segs, cur, prev = [], [], None
        for t, v in points:
            if prev and (t - prev).total_seconds() > gap:
                segs.append(cur)
                cur = []
            cur.append((t, v))
            prev = t
        segs.append(cur)
        for seg in segs:
            pts = ' '.join(f'{x(t):.1f},{y(min(v, vmax)):.1f}' for t, v in seg)
            if len(seg) == 1:
                t, v = seg[0]
                out.append(f'<circle cx="{x(t):.1f}" cy="{y(min(v, vmax)):.1f}" r="2" fill="#206bc4"/>')
            else:
                shape = 'polyline'
                out.append(f'<{shape} points="{pts}" fill="none" stroke="#206bc4" stroke-width="1.6" '
                           f'stroke-linejoin="round"/>')
    else:
        out.append(f'<text x="{pad_l + w / 2}" y="{pad_t + h / 2}" text-anchor="middle" fill="currentColor" '
                   f'fill-opacity="0.6">No data in this period</text>')
    out.append(f'<rect x="{pad_l}" y="{pad_t}" width="{w}" height="{h}" fill="none" stroke="currentColor" '
               f'stroke-opacity="0.25"/>')
    out.append('</svg>')
    return mark_safe(''.join(out))


def sparkline(values, units='', width=120, height=24):
    vals = [v for v in values if v is not None]
    if len(vals) < 2:
        return ''
    vmax = 100 if units == '%' else 1 if units == 'state' else max(vals) or 1
    vmin = 0 if units in ('%', 'state') else min(0, min(vals))
    rng = (vmax - vmin) or 1
    step = width / (len(vals) - 1)
    pts = ' '.join(f'{i * step:.1f},{height - 2 - (v - vmin) / rng * (height - 4):.1f}' for i, v in enumerate(vals))
    return mark_safe(f'<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}">'
                     f'<polyline points="{pts}" fill="none" stroke="#206bc4" stroke-width="1.3"/></svg>')
