"""Áp dụng topology (từ netmap_formats) vào NetBox cho một NetworkMap.

Khai báo (declarative): sau khi áp dụng, Site của map có đúng các node / link trong sơ đồ.
  - Node   -> Device trong Site (khớp tên, không phân biệt hoa thường). Chưa có thì TẠO (role đoán từ hình / nhãn,
              device type "Imported from network map"), ghi nhận là của map.
  - Link   -> Cable giữa 2 interface. Có tên interface thì dùng / tạo đúng interface đó; không có thì dùng lại cable
              sẵn có giữa 2 device, hết thì tạo interface ethN mới.
  - Đối tượng DO MAP TẠO mà không còn trong sơ đồ (cập nhật / rollback) -> xoá. Đối tượng có sẵn trước khi nhập
    không bao giờ bị xoá / sửa.
Mọi thay đổi đi qua ORM trong request -> có changelog của NetBox (user người bấm).
Rollback = áp dụng lại topology của revision cũ (tạo revision mới, lịch sử giữ nguyên).
Xem trước (dry run) = chạy thật trong transaction rồi rollback DB.
"""
from collections import defaultdict

from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.utils.text import slugify

from dcim.models import Cable, Device, DeviceRole, DeviceType, Interface, Manufacturer
from ipam.models import IPAddress

from .models import NetworkMapObject
from .netmap_formats import DEFAULT_ROLE, ROLE_INFO

GENERIC_TYPE = 'imported-network-map'
LIST_LIMIT = 200


class Result:
    def __init__(self):
        self.counts = defaultdict(int)
        self.changes = []           # (action, kind, text)
        self.warnings = []
        self.layout = {}

    def add(self, action, kind, text):
        self.counts[f'{kind}_{action}'] += 1
        if len(self.changes) < LIST_LIMIT:
            self.changes.append((action, kind, text))

    def as_dict(self):
        return {'counts': dict(self.counts), 'changes': self.changes, 'warnings': self.warnings[:LIST_LIMIT],
                'layout': self.layout}


def _role(slug, cache, res):
    if slug in cache:
        return cache[slug]
    name, color = ROLE_INFO.get(slug, ROLE_INFO[DEFAULT_ROLE])
    role = DeviceRole.objects.filter(slug=slug).first() or DeviceRole.objects.filter(name__iexact=name).first()
    if role is None:
        role = DeviceRole(name=name, slug=slug, color=color,
                          description='Created by network map import (Monitor → Network maps)')
        role.full_clean()
        role.save()
        res.add('created', 'role', name)
    cache[slug] = role
    return role


def _device_type(res):
    dt = DeviceType.objects.filter(slug=GENERIC_TYPE).first()
    if dt:
        return dt
    mfr = Manufacturer.objects.filter(slug='generic').first()
    if mfr is None:
        mfr = Manufacturer(name='Generic', slug='generic')
        mfr.full_clean()
        mfr.save()
    dt = DeviceType(manufacturer=mfr, model='Imported from network map', slug=GENERIC_TYPE, u_height=0,
                    comments='Device type tạm cho thiết bị tạo từ sơ đồ mạng; đổi sang model thật khi biết.')
    dt.full_clean()
    dt.save()
    res.add('created', 'device type', dt.model)
    return dt


def apply(netmap, topo, *, status='active'):
    """Áp dụng topo cho netmap (đã lưu, có site). Gọi bên trong transaction.atomic(). Trả về Result.as_dict()."""
    res = Result()
    site = netmap.site
    ct = {m: ContentType.objects.get_for_model(m) for m in (Device, Interface, Cable)}
    owned = {(o.object_type_id, o.object_id): o for o in NetworkMapObject.objects.filter(map=netmap)}
    seen = set()

    def own(obj, key=''):
        k = (ct[type(obj)].pk, obj.pk)
        seen.add(k)
        if k not in owned:
            owned[k] = NetworkMapObject.objects.create(map=netmap, object_type_id=k[0], object_id=obj.pk, key=key[:200])

    def is_owned(obj):
        return (ct[type(obj)].pk, obj.pk) in owned

    # ---------------------------------------------------------------- node -> Device
    role_cache = {}
    devices = {d.name.lower(): d for d in Device.objects.filter(site=site).select_related('role')}
    dtype = None
    by_name = {}
    for n in topo.get('nodes') or []:
        key = n['name'].lower()
        dev = devices.get(key)
        role = _role(n.get('role') or DEFAULT_ROLE, role_cache, res)
        if dev is None:
            dtype = dtype or _device_type(res)
            dev = Device(name=n['name'], site=site, role=role, device_type=dtype, status=status,
                         description=(n.get('description') or '')[:200],
                         comments=f'Created from network map "{netmap}".')
            dev.full_clean()
            dev.save()
            devices[key] = dev
            own(dev, n['name'])
            res.add('created', 'device', dev.name)
        elif is_owned(dev):
            seen.add((ct[Device].pk, dev.pk))
            if dev.role_id != role.pk or (n.get('description') or '') != dev.description:
                dev.snapshot()
                dev.role = role
                dev.description = (n.get('description') or '')[:200]
                dev.save()
                res.add('updated', 'device', dev.name)
            else:
                res.counts['device_unchanged'] += 1
        else:
            res.counts['device_existing'] += 1
        by_name[key] = dev
        if n.get('x') is not None and n.get('y') is not None:
            res.layout[f'device-{dev.pk}'] = [round(n['x'], 1), round(n['y'], 1)]

    # vùng của sơ đồ (zone) chỉ để vẽ lại trên bản đồ: lưu cùng toạ độ trong NetworkMap.layout['_zones']
    if topo.get('zones') and res.layout:
        res.layout['_zones'] = topo['zones']

    # ---------------------------------------------------------------- link -> Cable
    dev_ids = {d.pk for d in by_name.values()}
    itfs = defaultdict(dict)                      # device_id -> {tên thường: Interface}
    for i in Interface.objects.filter(device_id__in=dev_ids):
        itfs[i.device_id][i.name.lower()] = i
    pairs = defaultdict(list)                     # (dev a, dev b) -> [(cable, itf a, itf b)]
    cables = Cable.objects.filter(terminations___device__in=dev_ids).distinct().prefetch_related('terminations')
    for cable in cables:
        a = [t for t in cable.a_terminations if isinstance(t, Interface)]
        b = [t for t in cable.b_terminations if isinstance(t, Interface)]
        if len(a) == 1 and len(b) == 1:
            pairs[(a[0].device_id, b[0].device_id)].append((cable, a[0], b[0]))
            pairs[(b[0].device_id, a[0].device_id)].append((cable, b[0], a[0]))
    used_cables = set()

    def interface(dev, name):
        if name:
            itf = itfs[dev.pk].get(name.lower())
            if itf is not None:
                if is_owned(itf):
                    seen.add((ct[Interface].pk, itf.pk))
                return itf
        else:
            n = 0
            while f'eth{n}' in itfs[dev.pk]:
                n += 1
            name = f'eth{n}'
        itf = Interface(device=dev, name=name, type='other', description='Created from network map')
        itf.full_clean()
        itf.save()
        itfs[dev.pk][name.lower()] = itf
        own(itf, f'{dev.name}:{name}')
        res.add('created', 'interface', f'{dev.name} {name}')
        return itf

    for l in topo.get('links') or []:
        da, db = by_name.get(l['a'].lower()), by_name.get(l['b'].lower())
        if da is None or db is None:
            continue
        text = f"{da.name}{' ' + l['a_if'] if l['a_if'] else ''} ↔ {db.name}{' ' + l['b_if'] if l['b_if'] else ''}"
        found = None
        for cable, ia, ib in pairs.get((da.pk, db.pk), []):
            if cable.pk in used_cables:
                continue
            if (not l['a_if'] or ia.name.lower() == l['a_if'].lower()) and \
                    (not l['b_if'] or ib.name.lower() == l['b_if'].lower()):
                found = cable
                break
        if found is not None:
            used_cables.add(found.pk)
            if is_owned(found):
                seen.add((ct[Cable].pk, found.pk))
                for t in list(found.a_terminations) + list(found.b_terminations):
                    if isinstance(t, Interface) and is_owned(t):
                        seen.add((ct[Interface].pk, t.pk))
            # cable có sẵn của map: bổ sung nhãn / màu từ sơ đồ nếu đang trống (import bản cũ chưa có màu dây)
            fill = {k: v for k, v in (('label', (l.get('label') or '')[:100]), ('color', l.get('color') or ''))
                    if v and not getattr(found, k)}
            if fill and is_owned(found):
                for k, v in fill.items():
                    setattr(found, k, v)
                found.save()
                res.add('updated', 'cable', text)
            else:
                res.counts['cable_unchanged'] += 1
            continue
        ia, ib = interface(da, l['a_if']), interface(db, l['b_if'])
        busy = [i for i in (ia, ib) if i.cable_id]
        if busy:
            res.warnings.append(f'{text}: interface {", ".join(f"{i.device} {i.name}" for i in busy)} already has '
                                'another cable - link skipped')
            for i in (ia, ib):
                if is_owned(i):
                    seen.add((ct[Interface].pk, i.pk))
            continue
        cable = Cable(a_terminations=[ia], b_terminations=[ib], status='connected', label=(l.get('label') or '')[:100],
                      color=l.get('color') or '')
        cable.full_clean()
        cable.save()
        own(cable, text)
        ia.refresh_from_db()
        ib.refresh_from_db()
        used_cables.add(cable.pk)
        pairs[(da.pk, db.pk)].append((cable, ia, ib))
        pairs[(db.pk, da.pk)].append((cable, ib, ia))
        res.add('created', 'cable', text)

    unmapped = sum(1 for k, v in pairs.items() if k[0] < k[1] for c, _, _ in v if c.pk not in used_cables)
    if unmapped:
        res.warnings.append(f'{unmapped} existing cable(s) between devices of this site are not in the diagram '
                            '(left untouched)')

    # ---------------------------------------------------------------- dọn đối tượng của map không còn trong sơ đồ
    stale = [o for k, o in owned.items() if k not in seen]
    for model in (Cable, Interface, Device):          # cable trước, device sau
        for o in [o for o in stale if o.object_type_id == ct[model].pk]:
            obj = model.objects.filter(pk=o.object_id).first()
            if obj is None:
                o.delete()
                continue
            if model is Interface and obj.cable_id:
                res.warnings.append(f'Interface {obj.device} {obj.name} was removed from the diagram but is cabled '
                                    'outside the map: kept (no longer tracked)')
                o.delete()
                continue
            if model is Device:
                foreign = Interface.objects.filter(device=obj, cable__isnull=False).exclude(
                    pk__in=[k[1] for k in owned if k[0] == ct[Interface].pk]).exists()
                has_ip = IPAddress.objects.filter(interface__device=obj).exists()
                if foreign or has_ip:
                    res.warnings.append(f'Device {obj} was removed from the diagram but has '
                                        f'{"IP addresses" if has_ip else "other cables"}: kept (no longer tracked)')
                    o.delete()
                    continue
            label = str(obj) if model is not Interface else f'{obj.device} {obj.name}'
            obj.snapshot()
            obj.delete()
            o.delete()
            res.add('deleted', {Cable: 'cable', Interface: 'interface', Device: 'device'}[model], label)
    return res.as_dict()


def dry_run(netmap_factory, topo, request=None, **kwargs):
    """Chạy apply trong transaction rồi huỷ: trả về kế hoạch thay đổi, DB không đổi."""
    from core.signals import clear_events
    out = None
    try:
        with transaction.atomic():
            out = apply(netmap_factory(), topo, **kwargs)
            raise _Rollback
    except _Rollback:
        pass
    finally:
        if request is not None:
            clear_events.send(request)          # không gửi webhook / event rule cho thay đổi đã huỷ
    return out


class _Rollback(Exception):
    pass


# ============================================================================ xuất (để sửa ở ngoài rồi Update lại)
def current_topology(netmap):
    """Trạng thái HIỆN TẠI trong NetBox của site (mọi Device + cable giữa chúng), kèm toạ độ của map."""
    from .netmap_formats import guess_role
    devs = list(Device.objects.filter(site=netmap.site).select_related('role').order_by('name'))
    ids = {d.pk for d in devs}
    nodes = []
    for i, d in enumerate(devs):
        xy = (netmap.layout or {}).get(f'device-{d.pk}') or [120 + (i % 8) * 160, 100 + (i // 8) * 140]
        slug = d.role.slug if d.role and d.role.slug in ROLE_INFO else guess_role(str(d.role or ''), d.name)
        nodes.append({'name': d.name, 'role': slug, 'x': xy[0], 'y': xy[1], 'description': d.description or ''})
    links, done = [], set()
    for cable in Cable.objects.filter(terminations___device__in=ids).distinct().prefetch_related('terminations'):
        a = [t for t in cable.a_terminations if isinstance(t, Interface)]
        b = [t for t in cable.b_terminations if isinstance(t, Interface)]
        if len(a) == 1 and len(b) == 1 and a[0].device_id in ids and b[0].device_id in ids and cable.pk not in done:
            done.add(cable.pk)
            links.append({'a': a[0].device.name, 'a_if': a[0].name, 'b': b[0].device.name, 'b_if': b[0].name,
                          'label': cable.label or '', 'color': cable.color or ''})
    out = {'format': 'NetBox', 'nodes': nodes, 'links': links}
    if (netmap.layout or {}).get('_zones'):
        out['zones'] = netmap.layout['_zones']
    return out


def to_json(netmap, topo):
    import json
    return json.dumps({'netbox_map': 1, 'name': netmap.name, 'site': netmap.site.name,
                       'nodes': [{k: n[k] for k in ('name', 'role', 'x', 'y', 'description')} for n in topo['nodes']],
                       'links': topo['links']}, ensure_ascii=False, indent=2)


DRAWIO_STYLE = {
    'cloud': 'ellipse;shape=cloud;whiteSpace=wrap;html=1;',
    'router': 'ellipse;whiteSpace=wrap;html=1;aspect=fixed;',
    'firewall': 'shape=hexagon;perimeter=hexagonPerimeter2;whiteSpace=wrap;html=1;fixedSize=1;',
    'server': 'rounded=0;whiteSpace=wrap;html=1;',
    'storage': 'shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;size=10;',
}


def to_drawio(netmap, topo):
    """File .drawio (không nén). Nhãn cạnh "ethA ↔ ethB" -> nhập lại giữ đúng interface."""
    from xml.sax.saxutils import quoteattr
    cells, ids = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>'], {}
    for i, z in enumerate(topo.get('zones') or []):         # vùng vẽ trước (nằm dưới thiết bị)
        style = ('rounded=1;arcSize=4;' if z.get('rounded') else 'rounded=0;') + 'whiteSpace=wrap;html=1;zone=1;' + \
            (f"fillColor=#{z['fill']};" if z.get('fill') else 'fillColor=none;') + \
            (f"strokeColor=#{z['stroke']};" if z.get('stroke') else 'strokeColor=none;') + \
            ('dashed=1;' if z.get('dashed') else '') + \
            ('verticalAlign=top;align=left;spacingLeft=8;fontStyle=1;' if z.get('kind') == 'zone' else '')
        cells.append(f'<mxCell id="z{i}" value={quoteattr(z.get("name") or "")} style={quoteattr(style)} vertex="1" '
                     f'parent="1"><mxGeometry x="{float(z["x"]):.0f}" y="{float(z["y"]):.0f}" '
                     f'width="{float(z["w"]):.0f}" height="{float(z["h"]):.0f}" as="geometry"/></mxCell>')
    for i, n in enumerate(topo['nodes'], start=2):
        ids[n['name'].lower()] = f'n{i}'
        name, color = ROLE_INFO.get(n['role'], ROLE_INFO[DEFAULT_ROLE])
        style = DRAWIO_STYLE.get(n['role'], 'rounded=1;whiteSpace=wrap;html=1;') + \
            f'fillColor=#{color}33;strokeColor=#{color};role={n["role"]};'
        w, h = (120, 70) if n['role'] == 'cloud' else (110, 50)
        cells.append(f'<mxCell id="n{i}" value={quoteattr(n["name"])} style={quoteattr(style)} vertex="1" parent="1"'
                     f' tooltip={quoteattr(n.get("description") or name)}>'
                     f'<mxGeometry x="{float(n["x"]) - w / 2:.0f}" y="{float(n["y"]) - h / 2:.0f}" width="{w}" '
                     f'height="{h}" as="geometry"/></mxCell>')
    for j, l in enumerate(topo['links']):
        a, b = ids.get(l['a'].lower()), ids.get(l['b'].lower())
        if not a or not b:
            continue
        label = f"{l['a_if']} ↔ {l['b_if']}" if l['a_if'] and l['b_if'] else (l.get('label') or '')
        stroke = f"strokeColor=#{l['color']};strokeWidth=2;" if l.get('color') else ''
        cells.append(f'<mxCell id="e{j}" value={quoteattr(label)} style="endArrow=none;html=1;rounded=0;{stroke}" edge="1" '
                     f'parent="1" source="{a}" target="{b}"><mxGeometry relative="1" as="geometry"/></mxCell>')
    return ('<mxfile host="NetBox"><diagram id="netbox" name=' + quoteattr(netmap.name) + '><mxGraphModel><root>' +
            ''.join(cells) + '</root></mxGraphModel></diagram></mxfile>')


def new_site_slug(name):
    from dcim.models import Site
    base = slugify(name)[:90] or 'site'
    slug, i = base, 2
    while Site.objects.filter(slug=slug).exists():
        slug, i = f'{base}-{i}', i + 1
    return slug


def build_from_netbox(site, user=None, comment=''):
    """Dựng Network map cho site từ dữ liệu ĐANG CÓ trong NetBox (Device + Cable: do Scan, Zabbix import, nhập tay…).
    Không tạo / sở hữu / xoá đối tượng nào (map chỉ là lớp xem, NetworkMapObject trống) -> xoá map hay cập nhật bằng
    file sau này không đụng tới thiết bị có sẵn. Bản đồ luôn vẽ theo dữ liệu sống của site, chưa có toạ độ thì tự xếp
    tầng (layered). Đã có map cho site -> trả (map, False), không đổi gì.
    Trả (NetworkMap, created)."""
    import hashlib

    from django.utils import timezone

    from .models import NetworkMap, NetworkMapRevision
    from .netmap_formats import fingerprint
    existing = NetworkMap.objects.filter(site=site).first()
    if existing is not None:
        return existing, False
    name = site.name[:100]
    if NetworkMap.objects.filter(name=name).exists():
        name = f'{site.name} (auto)'[:100]
    netmap = NetworkMap(name=name, site=site, description='Built from NetBox data (devices + cables)'[:200],
                        comments=comment or 'Tạo tự động từ thiết bị + cable đang có trong NetBox.')
    netmap.full_clean()
    netmap.save()
    topo = current_topology(netmap)
    # toạ độ lưới tạm của current_topology không lưu: map mới không có layout -> bản đồ tự xếp tầng
    data = to_json(netmap, topo).encode()
    rev = NetworkMapRevision(
        map=netmap, number=1, status='applied', kind='import', file_name=f'{name}.json', file_format='NetBox',
        file_size=len(data), sha256=hashlib.sha256(data).hexdigest(), content=data, fingerprint=fingerprint(topo),
        topology=topo, user=user, comment=(comment or 'Built from NetBox data')[:200], applied=timezone.now(),
        result={'counts': {'device_existing': len(topo['nodes']), 'cable_existing': len(topo['links'])},
                'changes': [], 'warnings': [], 'layout': {}})
    rev.save()
    netmap.current_revision = rev
    netmap.save()
    return netmap, True
