"""Báo cáo SLA (tỉ lệ khả dụng) và dữ liệu bản đồ mạng (topology từ cable / cluster của NetBox)."""
import re
from collections import defaultdict
from datetime import timedelta

from django.contrib.contenttypes.models import ContentType
from django.db.models import Q, Sum
from django.utils import timezone

from dcim.models import Cable, Device, Interface
from virtualization.models import Cluster, VirtualMachine

from .models import Item, Problem, Trend, WebCheck

STATUS_COLOR = {'ok': '#2fb344', 'warning': '#f5b800', 'down': '#d63939', 'unknown': '#9aa0ac',
                'up': '#2fb344'}
# Đang được giám sát = HealthCheck đã ghi trạng thái thật (ok/warning/down); máy chưa giám sát mang 'unknown'.
# Bao gồm mọi cách đưa vào giám sát: tag monitor, tag job Monitor, hồ sơ tự đưa vào.
MONITORED = Q(custom_field_data__mon_status__in=['ok', 'warning', 'down'])


# ============================================================================ SLA
def sla_report(days=30, site_id=None, target=99.9):
    now = timezone.now()
    since = now - timedelta(days=days)
    ct_dev, ct_vm, ct_web = (ContentType.objects.get_for_model(m) for m in (Device, VirtualMachine, WebCheck))

    devs = Device.objects.filter(MONITORED)
    vms = VirtualMachine.objects.filter(MONITORED)
    webs = WebCheck.objects.all()
    if site_id:
        devs = devs.filter(site_id=site_id)
        vms = vms.filter(Q(site_id=site_id) | Q(cluster___site_id=site_id))
        webs = webs.filter(Q(device__site_id=site_id) | Q(virtual_machine__site_id=site_id))
    hosts = {(ct_dev.pk, h.pk): h for h in devs.select_related('site')}
    hosts.update({(ct_vm.pk, h.pk): h for h in vms.select_related('site', 'cluster')})
    hosts.update({(ct_web.pk, h.pk): h for h in webs})

    items = list(Item.objects.filter(
        Q(object_type=ct_dev, key='available') | Q(object_type=ct_vm, key='available')
        | Q(object_type=ct_web, key='web.up')))
    items = [i for i in items if (i.object_type_id, i.object_id) in hosts]
    agg = {r['item']: r for r in Trend.objects.filter(item__in=items, clock__gte=since)
           .values('item').annotate(s=Sum('value_sum'), n=Sum('num'))}

    # problem trong khoảng (bỏ mức Information)
    probs = defaultdict(list)
    for p in Problem.objects.filter(Q(resolved__isnull=True) | Q(resolved__gte=since), started__lte=now) \
            .exclude(severity='info').only('object_type_id', 'object_id', 'started', 'resolved', 'severity'):
        probs[(p.object_type_id, p.object_id)].append(p)

    rows = []
    for it in items:
        key = (it.object_type_id, it.object_id)
        host = hosts[key]
        a = agg.get(it.pk)
        if not a or not a['n']:
            continue
        avail = a['s'] / a['n'] * 100
        down_min = a['n'] - a['s']                      # mỗi mẫu ~ 1 phút
        plist = probs.get(key, [])
        overlap = sum(((p.resolved or now) - max(p.started, since)).total_seconds() for p in plist)
        resolved = [p for p in plist if p.resolved]
        mttr = (sum((p.resolved - p.started).total_seconds() for p in resolved) / len(resolved)) if resolved else None
        site = getattr(host, 'site', None) or (getattr(host, 'host', None) and getattr(host.host, 'site', None))
        rows.append({
            'host': host, 'kind': host._meta.verbose_name, 'site': site,
            'availability': avail, 'ok': avail >= target, 'down_minutes': round(down_min),
            'samples': a['n'], 'coverage': min(100.0, a['n'] / (days * 1440) * 100),
            'problems': len(plist), 'problem_hours': overlap / 3600,
            'mttr_minutes': mttr / 60 if mttr is not None else None,
        })
    rows.sort(key=lambda r: (r['availability'], str(r['host'])))

    sites = defaultdict(lambda: {'s': 0.0, 'n': 0, 'hosts': 0, 'breach': 0})
    for r in rows:
        k = r['site'].name if r['site'] else '(no site)'
        sites[k]['s'] += r['availability'] * r['samples']
        sites[k]['n'] += r['samples']
        sites[k]['hosts'] += 1
        sites[k]['breach'] += 0 if r['ok'] else 1
    site_rows = [{'name': k, 'availability': v['s'] / v['n'] if v['n'] else None, 'hosts': v['hosts'],
                  'breach': v['breach']} for k, v in sorted(sites.items())]
    total_n = sum(r['samples'] for r in rows)
    overall = sum(r['availability'] * r['samples'] for r in rows) / total_n if total_n else None
    return {'rows': rows, 'sites': site_rows, 'overall': overall, 'days': days, 'target': target,
            'since': since, 'breaches': sum(1 for r in rows if not r['ok'])}


# ============================================================================ Bản đồ mạng
def _node_id(obj):
    return f"{obj._meta.model_name}-{obj.pk}"


# Icon trên bản đồ. Thứ tự chọn: tag "icon-<tên>" > tên / model gợi ý thiết bị đặc biệt (WAF, diode...) > slug role
# > đoán từ tên role / model / tên thiết bị. Đổi icon: gắn tag icon-router, icon-waf...; đổi màu: màu của Device role.
MAP_ICONS = ('router', 'switch', 'firewall', 'waf', 'load-balancer', 'server', 'storage', 'access-point', 'cloud',
             'workstation', 'diode', 'phone', 'camera', 'printer', 'network-device')
ICON_SPECIAL = [(icon, re.compile(rx, re.I)) for icon, rx in (
    ('diode', r'diode|one.?way'),
    ('waf', r'\bwaf\d*\b|web.?app\w*.?firewall'),
    ('phone', r'\bphone\b|\bip.?phone|\bvoip'),
    ('camera', r'camera|\bcam\d*\b|\bnvr\b|\bcctv'),
    ('printer', r'printer|\bprint\b'),
)]
ICON_COLOR = {'router': '3f51b5', 'switch': '2196f3', 'firewall': 'f44336', 'waf': 'e65100', 'load-balancer': '9c27b0',
              'server': '4caf50', 'storage': '795548', 'access-point': '00bcd4', 'cloud': '607d8b',
              'workstation': '78909c', 'diode': '00897b', 'phone': '5c6bc0', 'camera': '546e7a', 'printer': '8d6e63',
              'network-device': '9e9e9e'}


def device_icon(d):
    from .netmap_formats import guess_role
    for t in d.tags.all():
        if t.slug.startswith('icon-') and t.slug[5:] in MAP_ICONS:
            return t.slug[5:]
    model = d.device_type.model if d.device_type_id else ''
    for icon, rx in ICON_SPECIAL:
        if rx.search(d.name or '') or rx.search(model):
            return icon
    slug = d.role.slug if d.role_id else ''
    if slug in MAP_ICONS and slug != 'network-device':
        return slug
    guess = guess_role(str(d.role or ''), model, d.name or '')
    return guess if guess in MAP_ICONS else 'network-device'


def topology(site_id=None, include_unmonitored=False):
    """Nút = Device / VM / Cluster; cạnh = cable giữa interface của 2 device, VM -> device chạy nó / cluster,
    cluster -> device thuộc cluster. Màu theo custom field mon_status / mon_link."""
    devs = Device.objects.select_related('site', 'role', 'cluster', 'device_type', 'device_type__manufacturer',
                                         'platform', 'primary_ip4', 'primary_ip6').prefetch_related('tags')
    vms = VirtualMachine.objects.select_related('site', 'cluster', 'device').prefetch_related('tags')
    if site_id:
        devs = devs.filter(site_id=site_id)
        vms = vms.filter(Q(site_id=site_id) | Q(cluster___site_id=site_id))
    if not include_unmonitored:
        devs = devs.filter(MONITORED)
        vms = vms.filter(MONITORED)
    devs, vms = list(devs.distinct()), list(vms.distinct())

    nodes, edges = {}, []

    def add(obj, kind, label=None, extra=None):
        cf = obj.custom_field_data or {}
        nid = _node_id(obj)
        nodes[nid] = {
            'id': nid, 'label': label or str(obj), 'kind': kind,
            'status': cf.get('mon_status') or 'unknown',
            'message': cf.get('mon_message') or '',
            'url': obj.get_absolute_url() + ('monitoring/' if kind in ('device', 'vm', 'container') else ''),
            'site': str(getattr(obj, 'site', '') or ''),
            **(extra or {}),
        }
        return nid

    for d in devs:
        icon = device_icon(d)
        ip = d.primary_ip4 or d.primary_ip6
        dtype = '' if not d.device_type_id or d.device_type.slug == 'imported-network-map' else \
            f'{d.device_type.manufacturer} {d.device_type.model}'
        add(d, 'device', extra={'role': str(d.role or ''), 'icon': icon,
                                'rcolor': '#' + ((d.role.color if d.role_id else '') or ICON_COLOR[icon]),
                                'ip': str(ip.address.ip) if ip else '', 'type': dtype,
                                'platform': str(d.platform or ''), 'description': d.description or ''})
    for v in vms:
        add(v, 'container' if (v.custom_field_data or {}).get('mon_method') == 'docker' else 'vm')

    # cable giữa interface của các device trên bản đồ
    dev_ids = {d.pk for d in devs}
    itf_ids = Interface.objects.filter(device_id__in=dev_ids, cable__isnull=False).values_list('cable_id', flat=True)
    for cable in Cable.objects.filter(pk__in=set(itf_ids)).prefetch_related('terminations'):
        a = [t for t in cable.a_terminations if isinstance(t, Interface)]
        b = [t for t in cable.b_terminations if isinstance(t, Interface)]
        if a and b and a[0].device_id in dev_ids and b[0].device_id in dev_ids:
            link = (cable.custom_field_data or {}).get('mon_link') or 'unknown'
            edges.append({'source': f'device-{a[0].device_id}', 'target': f'device-{b[0].device_id}',
                          'status': link, 'label': f'{a[0].name} ↔ {b[0].name}', 'url': cable.get_absolute_url(),
                          'a_if': a[0].name, 'b_if': b[0].name, 'kind': cable.label or '',
                          'ccolor': f'#{cable.color}' if cable.color else ''})

    # VM -> device chạy nó; không có thì -> cluster (cluster -> các device thuộc cluster)
    clusters = {}
    for v in vms:
        if v.device_id and v.device_id in dev_ids:
            edges.append({'source': _node_id(v), 'target': f'device-{v.device_id}', 'status': 'host', 'label': ''})
        elif v.cluster_id:
            clusters[v.cluster_id] = v.cluster
            edges.append({'source': _node_id(v), 'target': f'cluster-{v.cluster_id}', 'status': 'host', 'label': ''})
    for d in devs:
        if d.cluster_id:
            clusters[d.cluster_id] = d.cluster
            edges.append({'source': f'cluster-{d.cluster_id}', 'target': f'device-{d.pk}', 'status': 'host',
                          'label': ''})
    for c in clusters.values():
        add(c, 'cluster')

    for n in nodes.values():
        n['color'] = STATUS_COLOR.get(n['status'], STATUS_COLOR['unknown'])
    for e in edges:
        e['color'] = STATUS_COLOR.get(e['status'], '#9aa0ac') if e['status'] != 'host' else '#c0c4cc'
    return {'nodes': list(nodes.values()), 'edges': edges, 'time': timezone.now().isoformat()}
