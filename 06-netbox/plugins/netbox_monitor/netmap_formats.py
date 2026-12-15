"""Đọc file sơ đồ mạng (nhiều định dạng) thành một topology chung để đẩy vào NetBox.

Kết quả parse(): {'format': str, 'nodes': [...], 'links': [...], 'warnings': [...]}
  node = {'name', 'role', 'x', 'y', 'description'}      (x / y có thể None: bố cục tự động)
  link = {'a', 'a_if', 'b', 'b_if', 'label'}            (a / b = tên node; *_if = tên interface, có thể rỗng)

Định dạng hỗ trợ (nhận theo nội dung, đuôi file chỉ để gợi ý):
  draw.io / diagrams.net (.drawio, .xml, nén hoặc không; cả PNG / SVG / HTML xuất từ draw.io có nhúng sơ đồ),
  Visio (.vsdx), GraphML (.graphml - yEd...), GEXF (.gexf - Gephi), Graphviz DOT (.dot, .gv), Mermaid (.mmd, .md),
  JSON (bản xuất của NetBox, NetJSON NetworkGraph, Cytoscape, GNS3 .gns3, Excalidraw, {nodes, links|edges}),
  YAML (containerlab .clab.yml, {nodes, links}), EVE-NG (.unl), bảng nối dây CSV / TSV / XLSX.
Ảnh thường (JPG, PNG không nhúng sơ đồ...), PDF, Visio cũ .vsd, Packet Tracer .pkt: không đọc được cấu trúc -> báo lỗi rõ.

An toàn: XML đọc bằng defusedxml (cấm DTD / entity), giới hạn kích thước file, kích thước giải nén (zip / zlib),
số node / link. Không thực thi gì từ file.
"""
import base64
import csv
import hashlib
import html
import io
import json
import re
import urllib.parse
import zipfile
import zlib

from defusedxml import ElementTree as DET

MAX_FILE = 10 * 1024 * 1024          # 10 MB file tải lên
MAX_UNPACKED = 60 * 1024 * 1024      # tổng dung lượng giải nén (vsdx / xlsx / draw.io nén)
MAX_NODES = 2000
MAX_LINKS = 5000

SUPPORTED = ('draw.io (.drawio/.xml, PNG/SVG/HTML exported with the diagram embedded), Visio (.vsdx), '
             'GraphML (.graphml), GEXF (.gexf), Graphviz (.dot/.gv), Mermaid (.mmd/.md), '
             'JSON (NetBox export, NetJSON, Cytoscape, GNS3 .gns3, Excalidraw), YAML (containerlab), '
             'EVE-NG (.unl), CSV / TSV / XLSX cabling table')


class MapFormatError(ValueError):
    pass


# --------------------------------------------------------------------------------------------- vai trò thiết bị
# (slug role, tên, màu, regex trên style / master / nhãn)
ROLES = [
    ('firewall', 'Firewall', 'f44336', r'firewall|fortigate|fortinet|\basa\b|palo ?alto|pfsense|opnsense|checkpoint|'
                                       r'\bfw\d*\b|v?srx'),
    ('load-balancer', 'Load balancer', '9c27b0', r'load.?balanc|\bf5\b|haproxy|\blb\d*\b'),
    ('router', 'Router', '3f51b5', r'router|\bgateway\b|\bgw\d*\b|mikrotik|routeros|\bedge\b|\bisr\b|\basr\b|\bmx\d|'
                                   r'\bv?mx\b|vios|iosv|csr1000|xrv|ios-?xr|vyos|dynamips|\brt?\d+\b'),
    ('switch', 'Switch', '2196f3', r'switch|\bsw\d*\b|catalyst|nexus|nxos|\bcore\b|distribution|\baccess\b|\bl[23]\b|'
                                   r'leaf|spine|ceos|veos|arista|srlinux|\bsrl\d*\b|cumulus|sonic|iosvl2'),
    ('access-point', 'Access point', '00bcd4', r'access.?point|\bap\d*\b|wireless|wi-?fi|\bwlc\b'),
    ('storage', 'Storage', '795548', r'storage|\bnas\d*\b|\bsan\d*\b|netapp|synology'),
    ('server', 'Server', '4caf50', r'server|\bsrv\d*\b|esxi|proxmox|hyper-?v|\bhost\d*\b|\bvm\d*\b|database|'
                                   r'\bdb\d*\b|\bweb\d*\b|linux|ubuntu|debian|centos|windows'),
    ('cloud', 'Cloud / WAN', '607d8b', r'cloud|internet|\bwan\b|\bisp\b|\bmpls\b'),
    ('workstation', 'Workstation', '9e9e9e', r'\bpc\d*\b|workstation|laptop|desktop|client|terminal|vpcs'),
]
ROLE_RX = [(slug, re.compile(rx, re.I)) for slug, _, _, rx in ROLES]
ROLE_INFO = {slug: (name, color) for slug, name, color, _ in ROLES}
DEFAULT_ROLE = 'network-device'
ROLE_INFO[DEFAULT_ROLE] = ('Network device (map)', '9e9e9e')

IFACE_RX = re.compile(r'^[A-Za-z][\w./:-]{0,63}$')
LINK_SEP = re.compile(r'\s*(?:<->|<=>|↔|⇄|\s-\s|\s–\s|\s—\s|\sto\s|\|)\s*')
NETWORK_SHAPE = re.compile(r'cisco|network|router|switch|firewall|server|rack|cloud|access_point|accesspoint|'
                           r'storage|workstation|computer|pc|laptop|mainframe|hub|modem|wireless|load_balancer', re.I)


def guess_role(*texts):
    """Ưu tiên: 'role=<slug>' (file xuất từ NetBox) > gợi ý hình / master / kiểu > tên."""
    for text in texts:
        m = re.search(r'\brole=([\w-]+)', text or '')
        if m and m.group(1) in ROLE_INFO:
            return m.group(1)
    for text in texts:
        if text and text.strip() in ROLE_INFO:
            return text.strip()
        for slug, rx in ROLE_RX:
            if text and rx.search(text):
                return slug
    return DEFAULT_ROLE


def clean_label(value):
    """Nhãn (có thể là HTML của draw.io) -> (tên = dòng đầu, mô tả = các dòng sau)."""
    if not value:
        return '', ''
    text = re.sub(r'(?i)<br\s*/?>|</(div|p|li|tr|h\d)>', '\n', str(value))
    text = html.unescape(re.sub(r'<[^>]+>', '', text)).replace('\xa0', ' ')
    lines = [re.sub(r'\s+', ' ', ln).strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln]
    if not lines:
        return '', ''
    return lines[0][:64], ' · '.join(lines[1:])[:200]


def split_ifaces(label):
    """'Gi0/1 - Gi0/2', 'eth0 <-> eth1', 'eth0 | eth1' -> ('Gi0/1', 'Gi0/2'); không chắc chắn -> ('', '')."""
    name, _ = clean_label(label)
    parts = [p.strip() for p in LINK_SEP.split(name) if p.strip()] if name else []
    if len(parts) == 2 and all(IFACE_RX.match(p) for p in parts):
        return parts[0], parts[1]
    return '', ''


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _local(tag):
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''


def _xml(data):
    if isinstance(data, bytes):
        data = data.decode('utf-8-sig', 'replace')
    try:
        return DET.fromstring(data.strip())
    except Exception as exc:          # ParseError, DTDForbidden, EntitiesForbidden...
        raise MapFormatError(f'Invalid or unsafe XML: {exc}') from None


def _inflate(raw, wbits):
    d = zlib.decompressobj(wbits)
    out = d.decompress(raw, MAX_UNPACKED)
    if d.unconsumed_tail:
        raise MapFormatError('Compressed content too large')
    return out


# --------------------------------------------------------------------------------------------- bộ dựng chung
class Builder:
    """Gom node / link, đặt tên duy nhất, giới hạn kích thước."""

    def __init__(self, fmt):
        self.fmt = fmt
        self.nodes = {}           # id nguồn -> node
        self.names = {}           # tên thường -> số lần
        self.links = []
        self.warnings = []

    def node(self, nid, label='', role_hint='', x=None, y=None, description='', force=True):
        name, desc = clean_label(label)
        if not name and not force:
            return None
        if not name:
            name = f'{guess_role(role_hint).replace("network-device", "node")}-{len(self.nodes) + 1}'
        if nid in self.nodes:
            return self.nodes[nid]
        if len(self.nodes) >= MAX_NODES:
            raise MapFormatError(f'Too many nodes (max {MAX_NODES})')
        key = name.lower()
        if key in self.names:
            self.names[key] += 1
            new = f'{name}-{self.names[key]}'
            self.warnings.append(f'Duplicate name "{name}" renamed to "{new}"')
            name = new
            self.names[name.lower()] = 1
        else:
            self.names[key] = 1
        n = {'name': name, 'role': guess_role(role_hint, name), 'x': _num(x), 'y': _num(y),
             'description': (description or desc)[:200]}
        self.nodes[nid] = n
        return n

    def link(self, a, b, label='', a_if='', b_if=''):
        na, nb = self.nodes.get(a), self.nodes.get(b)
        if na is None or nb is None or na is nb:
            return
        if len(self.links) >= MAX_LINKS:
            raise MapFormatError(f'Too many links (max {MAX_LINKS})')
        if not (a_if or b_if) and label:
            a_if, b_if = split_ifaces(label)
        self.links.append({'a': na['name'], 'a_if': (a_if or '')[:64], 'b': nb['name'], 'b_if': (b_if or '')[:64],
                           'label': clean_label(label)[0][:100]})

    def result(self):
        if not self.nodes:
            raise MapFormatError(f'No network nodes found in this {self.fmt} file')
        return {'format': self.fmt, 'nodes': list(self.nodes.values()), 'links': self.links,
                'warnings': self.warnings}


# --------------------------------------------------------------------------------------------- draw.io
def _drawio_models(root):
    """mxfile (nhiều trang, có thể nén) / mxGraphModel -> [(tên trang, mxGraphModel)]."""
    if _local(root.tag) == 'mxGraphModel':
        return [('', root)]
    pages = []
    for diag in root.iter():
        if _local(diag.tag) != 'diagram':
            continue
        model = next((c for c in diag if _local(c.tag) == 'mxGraphModel'), None)
        if model is None and (diag.text or '').strip():
            try:
                raw = base64.b64decode(diag.text.strip())
                xml = urllib.parse.unquote(_inflate(raw, -15).decode('utf-8', 'replace'))
            except (ValueError, zlib.error) as exc:
                raise MapFormatError(f'Cannot decompress draw.io page: {exc}') from None
            model = _xml(xml)
        if model is not None:
            pages.append((diag.get('name') or '', model))
    return pages


def parse_drawio(root, fmt='draw.io'):
    pages = _drawio_models(root)
    if not pages:
        raise MapFormatError('draw.io file has no diagram page')
    b = Builder(fmt)
    if len(pages) > 1:
        b.warnings.append(f'{len(pages)} pages: only the first page "{pages[0][0]}" was imported')
    cells = {}
    for c in pages[0][1].iter():
        if _local(c.tag) in ('mxCell', 'object', 'UserObject'):
            cell = c if _local(c.tag) == 'mxCell' else next((x for x in c if _local(x.tag) == 'mxCell'), None)
            if cell is None:
                continue
            cid = c.get('id') or cell.get('id')
            label = c.get('label') if _local(c.tag) != 'mxCell' else c.get('value')
            geo = next((g for g in cell if _local(g.tag) == 'mxGeometry'), None)
            cells[cid] = {'id': cid, 'parent': cell.get('parent'), 'style': cell.get('style') or '',
                          'value': label or '', 'vertex': cell.get('vertex') == '1', 'edge': cell.get('edge') == '1',
                          'source': cell.get('source'), 'target': cell.get('target'),
                          'x': _num(geo.get('x')) if geo is not None else None,
                          'y': _num(geo.get('y')) if geo is not None else None,
                          'w': _num(geo.get('width')) if geo is not None else None,
                          'h': _num(geo.get('height')) if geo is not None else None,
                          'tooltip': c.get('tooltip') or ''}

    def absolute(cid):
        x = y = 0.0
        seen = set()
        while cid in cells and cid not in seen:
            seen.add(cid)
            c = cells[cid]
            if c['edge']:
                break
            x += c['x'] or 0
            y += c['y'] or 0
            cid = c['parent']
        return x, y

    def is_container(c):
        s = c['style']
        return 'swimlane' in s or 'group' in s.split(';') or 'container=1' in s

    edge_labels = {}
    for c in cells.values():
        if c['vertex'] and c['parent'] in cells and cells[c['parent']]['edge']:
            edge_labels.setdefault(c['parent'], []).append(c['value'])
    for c in cells.values():
        if not c['vertex'] or c['id'] in ('0', '1') or (c['parent'] in cells and cells[c['parent']]['edge']):
            continue
        s = c['style']
        if s.startswith('text;') or 'edgeLabel' in s or is_container(c):
            continue
        name, _ = clean_label(c['value'])
        if not name and not NETWORK_SHAPE.search(s):
            continue                       # hình trang trí không nhãn
        x, y = absolute(c['id'])
        b.node(c['id'], c['value'], role_hint=s, x=x + (c['w'] or 0) / 2, y=y + (c['h'] or 0) / 2,
               description=c['tooltip'])

    def owner(cid):
        """Đầu dây nối vào hình con (cổng) -> leo lên tới node."""
        seen = set()
        while cid and cid not in b.nodes and cid in cells and cid not in seen:
            seen.add(cid)
            cid = cells[cid]['parent']
        return cid if cid in b.nodes else None

    for c in cells.values():
        if c['edge']:
            a, z = owner(c['source']), owner(c['target'])
            if a and z:
                label = c['value'] or ' '.join(clean_label(v)[0] for v in edge_labels.get(c['id'], []))
                b.link(a, z, label)
            elif c['source'] or c['target']:
                b.warnings.append(f'Connector {c["id"]} is not attached to two devices: skipped')
    return b.result()


# --------------------------------------------------------------------------------------------- Visio .vsdx
def parse_vsdx(zf):
    names = zf.namelist()
    page = next((n for n in sorted(names) if re.match(r'visio/pages/page\d+\.xml$', n)), None)
    if not page:
        raise MapFormatError('Visio file has no page')
    b = Builder('Visio')
    masters = {}
    if 'visio/masters/masters.xml' in names:
        for m in _xml(zf.read('visio/masters/masters.xml')).iter():
            if _local(m.tag) == 'Master':
                masters[m.get('ID')] = (m.get('NameU') or m.get('Name') or '')
    pages = [n for n in names if re.match(r'visio/pages/page\d+\.xml$', n)]
    if len(pages) > 1:
        b.warnings.append(f'{len(pages)} pages: only {page.split("/")[-1]} was imported')
    root = _xml(zf.read(page))

    def text_of(shape):
        t = next((x for x in shape if _local(x.tag) == 'Text'), None)
        return ' '.join(''.join(t.itertext()).split()) if t is not None else ''

    def cells_of(shape):
        return {c.get('N'): c.get('V') for c in shape if _local(c.tag) == 'Cell'}

    top = {}            # id shape bất kỳ -> id shape cấp cao nhất
    shapes = {}

    def walk(parent, top_id):
        for s in parent:
            if _local(s.tag) == 'Shapes':
                walk(s, top_id)
            elif _local(s.tag) == 'Shape':
                sid = s.get('ID')
                t = top_id or sid
                top[sid] = t
                if top_id is None:
                    shapes[sid] = s
                for child in s:
                    if _local(child.tag) == 'Shapes':
                        walk(child, t)

    shapes_root = next((x for x in root if _local(x.tag) == 'Shapes'), None)
    if shapes_root is not None:
        walk(shapes_root, None)
    connectors = set()
    for sid, s in shapes.items():
        master = masters.get(s.get('Master'), '') or s.get('NameU') or ''
        cells = cells_of(s)
        if 'BeginX' in cells or re.search(r'connector|dynamic|line', master, re.I):
            connectors.add(sid)
            continue
        text = text_of(s)
        if not text and not NETWORK_SHAPE.search(master):
            continue
        x, y = _num(cells.get('PinX')), _num(cells.get('PinY'))
        b.node(sid, text or '', role_hint=master, x=x * 100 if x is not None else None,
               y=-y * 100 if y is not None else None)
    ends = {}
    connects = next((x for x in root if _local(x.tag) == 'Connects'), None)
    for c in (connects if connects is not None else []):
        frm, cell, to = c.get('FromSheet'), c.get('FromCell') or '', top.get(c.get('ToSheet'), c.get('ToSheet'))
        if frm in connectors:
            ends.setdefault(frm, {})['a' if cell.startswith('Begin') else 'b'] = to
    for cid, e in ends.items():
        if e.get('a') and e.get('b'):
            b.link(e['a'], e['b'], text_of(shapes[cid]))
    return b.result()


# --------------------------------------------------------------------------------------------- GraphML / GEXF
def parse_graphml(root):
    b = Builder('GraphML')
    keys = {k.get('id'): (k.get('attr.name') or '').lower() for k in root.iter() if _local(k.tag) == 'key'}

    def datas(el):
        out = {}
        for d in el:
            if _local(d.tag) == 'data':
                out[keys.get(d.get('key'), d.get('key'))] = d
        return out

    def label_of(el, kind):
        for d in datas(el).values():
            for x in d.iter():
                if _local(x.tag) == kind and (x.text or '').strip():
                    return x.text
        for name, d in datas(el).items():
            if name in ('label', 'name', 'hostname') and (d.text or '').strip():
                return d.text
        return ''

    for n in root.iter():
        if _local(n.tag) != 'node' or any(_local(c.tag) == 'graph' for c in n):
            continue                       # node chứa graph con = nhóm
        geo = next((x for x in n.iter() if _local(x.tag) == 'Geometry'), None)
        hint = ' '.join(filter(None, [(datas(n).get('type').text if datas(n).get('type') is not None else ''),
                                      ' '.join(x.get('configuration', '') for x in n.iter())]))
        x = y = None
        if geo is not None:
            x = (_num(geo.get('x')) or 0) + (_num(geo.get('width')) or 0) / 2
            y = (_num(geo.get('y')) or 0) + (_num(geo.get('height')) or 0) / 2
        b.node(n.get('id'), label_of(n, 'NodeLabel') or n.get('id'), role_hint=hint, x=x, y=y)
    for e in root.iter():
        if _local(e.tag) != 'edge':
            continue
        d = datas(e)
        txt = lambda k: (d[k].text or '').strip() if k in d and d[k].text else ''
        b.link(e.get('source'), e.get('target'), label_of(e, 'EdgeLabel'),
               txt('source_port') or txt('sourceport') or txt('src_port') or e.get('sourceport') or '',
               txt('target_port') or txt('targetport') or txt('dst_port') or e.get('targetport') or '')
    return b.result()


def parse_gexf(root):
    b = Builder('GEXF')
    for n in root.iter():
        if _local(n.tag) == 'node':
            pos = next((x for x in n if _local(x.tag) == 'position'), None)
            b.node(n.get('id'), n.get('label') or n.get('id'),
                   x=pos.get('x') if pos is not None else None,
                   y=-(_num(pos.get('y')) or 0) if pos is not None else None)
    for e in root.iter():
        if _local(e.tag) == 'edge':
            b.link(e.get('source'), e.get('target'), e.get('label') or '')
    return b.result()


# --------------------------------------------------------------------------------------------- EVE-NG .unl
def parse_eveng(root):
    b = Builder('EVE-NG')
    nets = {}
    for net in root.iter():
        if _local(net.tag) == 'network':
            nets[net.get('id')] = {'name': net.get('name') or f'net{net.get("id")}', 'type': net.get('type') or '',
                                   'ends': [], 'x': net.get('left'), 'y': net.get('top')}
    for n in root.iter():
        if _local(n.tag) != 'node':
            continue
        b.node('n' + n.get('id', ''), n.get('name') or '', role_hint=' '.join(
            [n.get('template') or '', n.get('image') or '', n.get('icon') or '']), x=n.get('left'), y=n.get('top'))
        for itf in n:
            if _local(itf.tag) == 'interface' and itf.get('network_id') in nets:
                nets[itf.get('network_id')]['ends'].append(('n' + n.get('id', ''), itf.get('name') or ''))
    for nid, net in nets.items():
        ends = net['ends']
        if len(ends) == 2:
            b.link(ends[0][0], ends[1][0], '', ends[0][1], ends[1][1])
        elif len(ends) > 2 or net['type'].startswith('pnet'):
            # mạng dùng chung (bridge / cloud) = một node trung gian
            b.node('net' + nid, net['name'], role_hint='cloud' if net['type'].startswith('pnet') else 'switch',
                   x=net['x'], y=net['y'])
            for node_id, ifname in ends:
                b.link(node_id, 'net' + nid, '', ifname, '')
    return b.result()


# --------------------------------------------------------------------------------------------- DOT
DOT_ID = r'"(?:[^"\\]|\\.)*"|[\w.\u0080-￿]+'


def _dot_id(tok):
    tok = tok.strip()
    return tok[1:-1].replace('\\"', '"') if tok.startswith('"') else tok


def _dot_attrs(text):
    return {k.lower(): _dot_id(v) for k, v in re.findall(rf'(\w+)\s*=\s*({DOT_ID}|<[^>]*>)', text or '')}


def parse_dot(text):
    b = Builder('Graphviz DOT')
    text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
    text = re.sub(r'(?m)^\s*(#|//).*$', '', text)
    text = re.sub(r'(?m)\s//[^"\n]*$', '', text)
    body = text[text.find('{') + 1: text.rfind('}')] if '{' in text else text
    labels, roles = {}, {}
    endpoint = rf'(?:{DOT_ID})(?:\s*:\s*(?:{DOT_ID}))?'
    stmts = [s.strip() for s in re.split(r';|\n', body) if s.strip()]
    pending_edges = []
    for s in stmts:
        s = re.sub(r'^\s*subgraph\b[^{]*\{|^\s*\}|\{|\}', ' ', s).strip()
        if not s or re.match(r'^(graph|node|edge)\s*\[', s) or re.match(r'^\w+\s*=', s):
            continue
        m = re.match(rf'^({endpoint}(?:\s*(?:--|->)\s*{endpoint})+)\s*(\[.*\])?$', s, re.S)
        if m:
            parts = re.split(r'\s*(?:--|->)\s*', m.group(1))
            pending_edges.append((parts, _dot_attrs(m.group(2))))
            continue
        m = re.match(rf'^({DOT_ID})\s*(\[.*\])?$', s, re.S)
        if m:
            nid, attrs = _dot_id(m.group(1)), _dot_attrs(m.group(2))
            labels[nid] = attrs.get('label') or labels.get(nid) or nid
            roles[nid] = ' '.join([attrs.get('shape', ''), attrs.get('image', ''), attrs.get('class', '')])
            pos = attrs.get('pos', '')
            xy = [p for p in re.split(r'[,!]', pos) if p]
            b.node(nid, labels[nid].replace('\\n', '\n'), roles[nid],
                   x=xy[0] if len(xy) >= 2 else None, y=-(_num(xy[1]) or 0) if len(xy) >= 2 else None)
    for parts, attrs in pending_edges:
        eps = []
        for p in parts:
            m = re.match(rf'^({DOT_ID})(?:\s*:\s*({DOT_ID}))?$', p.strip())
            if not m:
                continue
            nid = _dot_id(m.group(1))
            b.node(nid, labels.get(nid, nid).replace('\\n', '\n'), roles.get(nid, ''))
            eps.append((nid, _dot_id(m.group(2)) if m.group(2) else ''))
        for (a, a_if), (z, z_if) in zip(eps, eps[1:]):
            b.link(a, z, attrs.get('label', ''), a_if or attrs.get('taillabel', '') or attrs.get('tailport', ''),
                   z_if or attrs.get('headlabel', '') or attrs.get('headport', ''))
    return b.result()


# --------------------------------------------------------------------------------------------- Mermaid
MM_NODE = re.compile(r'([A-Za-z0-9_][\w.-]*)\s*(\(\(|\[\[|\[\(|\[/|\[\\|\(\[|\{\{|\[|\(|\{|>)(.*?)(\)\)|\]\]|\)\]|/\]|\\\]|\]\)|\}\}|\]|\)|\})')
MM_EDGE = re.compile(r'\s*(?:<?(?:-{2,}|={2,}|-\.+-?)(?:>|o|x)?)(?:\s*\|([^|]*)\|)?\s*')


def parse_mermaid(text):
    m = re.search(r'```mermaid\s*(.*?)```', text, re.S)
    if m:
        text = m.group(1)
    b = Builder('Mermaid')
    labels, shapes = {}, {}
    for raw in text.splitlines():
        line = raw.split('%%')[0].strip()
        if not line or re.match(r'^(graph|flowchart)\b', line) or re.match(
                r'^(subgraph|end|style|classDef|class|linkStyle|click|direction)\b', line):
            continue
        for nm in MM_NODE.finditer(line):
            labels[nm.group(1)] = nm.group(3).strip().strip('"')
            shapes[nm.group(1)] = nm.group(2)
        line = MM_NODE.sub(lambda mm: mm.group(1), line)
        line = re.sub(r'--\s*([^->|]+?)\s*(-->|---)', r'-->|\1|', line)     # A -- text --> B
        parts, labels_e = [], []
        pos = 0
        for em in MM_EDGE.finditer(line):
            if em.start() == em.end():
                continue
            parts.append(line[pos:em.start()])
            labels_e.append(em.group(1) or '')
            pos = em.end()
        parts.append(line[pos:])
        groups = [[x.strip() for x in p.split('&') if x.strip()] for p in parts]
        groups = [g for g in groups if g]
        for g in groups:
            for nid in g:
                b.node(nid, labels.get(nid, nid), 'cloud' if shapes.get(nid) == '((' else '')
        if len(groups) < 2:
            continue
        for i in range(len(groups) - 1):
            for a in groups[i]:
                for z in groups[i + 1]:
                    b.link(a, z, labels_e[i] if i < len(labels_e) else '')
    return b.result()


# --------------------------------------------------------------------------------------------- JSON / YAML
def _first(d, *keys, default=''):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ''):
            return d[k]
    return default


def parse_struct(data, fmt='JSON'):
    """Đối tượng JSON / YAML đã nạp -> topology. Nhận nhiều lược đồ."""
    if not isinstance(data, (dict, list)):
        raise MapFormatError('Unrecognized JSON/YAML structure')
    # containerlab
    if isinstance(data, dict) and isinstance(data.get('topology'), dict) and isinstance(
            data['topology'].get('nodes'), dict):
        b = Builder('containerlab')
        for name, n in data['topology']['nodes'].items():
            n = n or {}
            hint = ' '.join(str(n.get(k, '')) for k in ('kind', 'image', 'type'))
            b.node(name, name, hint, description=str(n.get('kind', ''))[:200])
        for link in data['topology'].get('links') or []:
            eps = (link or {}).get('endpoints') or []
            if len(eps) == 2:
                (a, _, ai), (z, _, zi) = (str(e).partition(':') for e in eps)
                b.link(a, z, '', ai, zi)
        return b.result()
    # GNS3 project
    if isinstance(data, dict) and isinstance(data.get('topology'), dict) and 'links' in data['topology']:
        b = Builder('GNS3')
        ports = {}
        for n in data['topology'].get('nodes') or []:
            b.node(n.get('node_id'), n.get('name') or '', ' '.join([str(n.get('node_type', '')),
                                                                    str(n.get('symbol', ''))]),
                   x=n.get('x'), y=n.get('y'))
            for p in n.get('ports') or []:
                ports[(n.get('node_id'), p.get('adapter_number'), p.get('port_number'))] = p.get('name') or ''
        for link in data['topology'].get('links') or []:
            ends = link.get('nodes') or []
            if len(ends) == 2:
                names = [ports.get((e.get('node_id'), e.get('adapter_number'), e.get('port_number')))
                         or (e.get('label') or {}).get('text', '') for e in ends]
                b.link(ends[0].get('node_id'), ends[1].get('node_id'), '', names[0], names[1])
        return b.result()
    # Excalidraw
    if isinstance(data, dict) and data.get('type') == 'excalidraw':
        b = Builder('Excalidraw')
        els = [e for e in data.get('elements') or [] if not e.get('isDeleted')]
        texts = {e.get('containerId'): e.get('text', '') for e in els if e.get('type') == 'text' and e.get('containerId')}
        for e in els:
            if e.get('type') in ('rectangle', 'ellipse', 'diamond', 'image'):
                b.node(e['id'], texts.get(e['id'], ''), e.get('type'),
                       x=(_num(e.get('x')) or 0) + (_num(e.get('width')) or 0) / 2,
                       y=(_num(e.get('y')) or 0) + (_num(e.get('height')) or 0) / 2, force=False)
        for e in els:
            if e.get('type') in ('arrow', 'line'):
                s, t = (e.get('startBinding') or {}).get('elementId'), (e.get('endBinding') or {}).get('elementId')
                if s and t:
                    b.link(s, t, texts.get(e['id'], ''))
        return b.result()
    # Cytoscape
    els = data.get('elements') if isinstance(data, dict) else None
    if els is not None:
        if isinstance(els, dict):
            nodes, edges = els.get('nodes') or [], els.get('edges') or []
        else:
            nodes = [e for e in els if 'source' not in (e.get('data') or {})]
            edges = [e for e in els if 'source' in (e.get('data') or {})]
        b = Builder('Cytoscape')
        for n in nodes:
            d, p = n.get('data') or {}, n.get('position') or {}
            b.node(d.get('id'), _first(d, 'label', 'name', 'id'), _first(d, 'role', 'type', 'kind'),
                   x=p.get('x'), y=p.get('y'))
        for e in edges:
            d = e.get('data') or {}
            b.link(d.get('source'), d.get('target'), _first(d, 'label', 'name'),
                   _first(d, 'source_interface', 'a_if', 'sourcePort'), _first(d, 'target_interface', 'b_if',
                                                                              'targetPort'))
        return b.result()
    # NetBox export / NetJSON / {nodes, links|edges}
    if isinstance(data, dict) and isinstance(data.get('nodes'), list):
        fmt = 'NetBox map JSON' if data.get('netbox_map') else ('NetJSON' if data.get('type') == 'NetworkGraph'
                                                                 else fmt)
        b = Builder(fmt)
        for i, n in enumerate(data['nodes']):
            if not isinstance(n, dict):
                n = {'id': str(n), 'name': str(n)}
            props = n.get('properties') or {}
            nid = str(_first(n, 'id', 'name', 'label', default=i))
            b.node(nid, str(_first(n, 'name', 'label', 'hostname', 'id', default=nid)),
                   str(_first(n, 'role', 'type', 'kind', 'device_type', 'group') or _first(props, 'role', 'type')),
                   x=_first(n, 'x', default=None), y=_first(n, 'y', default=None),
                   description=str(_first(n, 'description') or _first(props, 'description')))
        by_name = {v['name']: k for k, v in b.nodes.items()}
        for e in data.get('links') or data.get('edges') or []:
            if not isinstance(e, dict):
                continue
            a = str(_first(e, 'a', 'source', 'from', 'src'))
            z = str(_first(e, 'b', 'target', 'to', 'dst'))
            a, z = (a if a in b.nodes else by_name.get(a, a)), (z if z in b.nodes else by_name.get(z, z))
            props = e.get('properties') or {}
            b.link(a, z, str(_first(e, 'label', 'name') or _first(props, 'label')),
                   str(_first(e, 'a_if', 'a_interface', 'source_interface', 'sourcePort', 'source_port')),
                   str(_first(e, 'b_if', 'b_interface', 'target_interface', 'targetPort', 'target_port')))
        return b.result()
    raise MapFormatError('Unrecognized JSON/YAML structure (expected nodes + links, NetJSON, Cytoscape, GNS3, '
                         'Excalidraw or containerlab)')


# --------------------------------------------------------------------------------------------- bảng nối dây
COLS = {
    'a': ('a_device', 'device_a', 'side_a', 'source', 'src', 'from', 'node_a', 'a', 'local_device', 'device',
          'hostname', 'host', 'switch', 'local_host'),
    'a_if': ('a_interface', 'interface_a', 'termination_a', 'source_port', 'src_port', 'from_port', 'local_interface',
             'local_port', 'port_a', 'a_port', 'interface', 'port', 'a_if'),
    'b': ('b_device', 'device_b', 'side_b', 'target', 'dst', 'to', 'node_b', 'b', 'remote_device', 'neighbor',
          'neighbour', 'peer', 'remote_host', 'neighbor_device'),
    'b_if': ('b_interface', 'interface_b', 'termination_b', 'target_port', 'dst_port', 'to_port', 'remote_interface',
             'remote_port', 'port_b', 'b_port', 'neighbor_interface', 'neighbor_port', 'peer_interface', 'b_if'),
    'a_role': ('a_role', 'role_a', 'source_role', 'role', 'device_role'),
    'b_role': ('b_role', 'role_b', 'target_role', 'remote_role'),
    'label': ('label', 'cable', 'cable_label', 'description', 'note', 'notes'),
}


def parse_rows(rows, fmt):
    rows = [[(c or '').strip() for c in r] for r in rows if any((c or '').strip() for c in r)]
    if len(rows) < 2:
        raise MapFormatError('Table needs a header row and at least one data row')
    head = [re.sub(r'[^a-z0-9]+', '_', h.lower()).strip('_') for h in rows[0]]
    idx = {}
    for key, names in COLS.items():
        for n in names:
            if n in head:
                idx[key] = head.index(n)
                break
    if 'a' not in idx:
        raise MapFormatError('Table header not recognized: need columns like "a_device, a_interface, b_device, '
                             'b_interface" (or source/target, device/interface/neighbor)')
    b = Builder(fmt)
    get = lambda r, k: r[idx[k]] if k in idx and idx[k] < len(r) else ''
    for r in rows[1:]:
        a, z = get(r, 'a'), get(r, 'b')
        if a:
            b.node(a.lower(), a, get(r, 'a_role'))
        if z:
            b.node(z.lower(), z, get(r, 'b_role'))
        if a and z:
            b.link(a.lower(), z.lower(), get(r, 'label'), get(r, 'a_if'), get(r, 'b_if'))
    return b.result()


def parse_xlsx(zf):
    names = zf.namelist()
    shared = []
    if 'xl/sharedStrings.xml' in names:
        for si in _xml(zf.read('xl/sharedStrings.xml')):
            shared.append(''.join(t.text or '' for t in si.iter() if _local(t.tag) == 't'))
    sheet = 'xl/worksheets/sheet1.xml' if 'xl/worksheets/sheet1.xml' in names else next(
        (n for n in sorted(names) if n.startswith('xl/worksheets/sheet')), None)
    if not sheet:
        raise MapFormatError('Excel file has no worksheet')
    rows = []
    for row in _xml(zf.read(sheet)).iter():
        if _local(row.tag) != 'row':
            continue
        vals = {}
        for c in row:
            if _local(c.tag) != 'c':
                continue
            col = re.match(r'[A-Z]+', c.get('r') or 'A').group(0)
            ci = 0
            for ch in col:
                ci = ci * 26 + ord(ch) - 64
            v = next((x.text for x in c if _local(x.tag) == 'v'), None)
            if c.get('t') == 's' and v is not None and v.isdigit() and int(v) < len(shared):
                v = shared[int(v)]
            elif c.get('t') == 'inlineStr':
                v = ''.join(t.text or '' for t in c.iter() if _local(t.tag) == 't')
            vals[ci - 1] = v or ''
        if vals:
            rows.append([vals.get(i, '') for i in range(max(vals) + 1)])
    return parse_rows(rows, 'Excel (.xlsx)')


# --------------------------------------------------------------------------------------------- nhận dạng
def _png_drawio(data):
    pos = 8
    while pos + 8 <= len(data):
        ln = int.from_bytes(data[pos:pos + 4], 'big')
        ctype = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + ln]
        pos += 12 + ln
        if ctype in (b'tEXt', b'zTXt', b'iTXt'):
            key, _, rest = chunk.partition(b'\0')
            if key != b'mxfile':
                continue
            if ctype == b'zTXt':
                rest = _inflate(rest[1:], 15)
            elif ctype == b'iTXt':
                flag, rest = rest[0], rest[2:]
                rest = rest.split(b'\0', 2)[-1]
                if flag:
                    rest = _inflate(rest, 15)
            return urllib.parse.unquote(rest.decode('utf-8', 'replace'))
    return None


def _zip(data):
    zf = zipfile.ZipFile(io.BytesIO(data))
    if sum(i.file_size for i in zf.infolist()) > MAX_UNPACKED:
        raise MapFormatError('Archive content too large')
    return zf


def parse(data, filename=''):
    """bytes + tên file -> topology. Lỗi -> MapFormatError (thông báo cho người dùng)."""
    if not data:
        raise MapFormatError('Empty file')
    if len(data) > MAX_FILE:
        raise MapFormatError(f'File too large (max {MAX_FILE // 1024 // 1024} MB)')
    ext = filename.lower().rsplit('.', 1)[-1] if '.' in filename else ''
    head = data[:16]

    if head.startswith(b'PK\x03\x04'):
        try:
            zf = _zip(data)
        except zipfile.BadZipFile:
            raise MapFormatError('Corrupted ZIP-based file') from None
        names = zf.namelist()
        if any(n.startswith('visio/') for n in names):
            return parse_vsdx(zf)
        if any(n.startswith('xl/') for n in names):
            return parse_xlsx(zf)
        raise MapFormatError(f'Unsupported ZIP-based file ({ext or "?"}). Supported: {SUPPORTED}')
    if head.startswith(b'\x89PNG'):
        xml = _png_drawio(data)
        if xml:
            return parse_drawio(_xml(xml), 'draw.io (PNG)')
        raise MapFormatError('This PNG is a plain image: it has no network structure. In draw.io use '
                             'File → Export as → PNG with "Include a copy of my diagram", or upload the .drawio file.')
    if head.startswith((b'\xff\xd8', b'GIF8', b'BM')) or head[:4] == b'RIFF' or ext in ('jpg', 'jpeg', 'webp',
                                                                                       'bmp', 'gif', 'tif', 'tiff'):
        raise MapFormatError('Images contain no network structure (devices / links). Export the diagram from your '
                             f'drawing tool in one of: {SUPPORTED}')
    if head.startswith(b'%PDF'):
        raise MapFormatError(f'PDF has no machine-readable topology. Export the source diagram as: {SUPPORTED}')
    if head.startswith(b'\xd0\xcf\x11\xe0'):
        raise MapFormatError('Old binary Office file (.vsd / .xls): save it as .vsdx / .xlsx first')
    if ext == 'pkt':
        raise MapFormatError('Packet Tracer .pkt files are encrypted and cannot be read: export a cabling table '
                             '(CSV) or redraw in draw.io')

    text = data.decode('utf-8-sig', 'replace')
    st = text.lstrip()
    if st.startswith(('{', '[')):
        try:
            return parse_struct(json.loads(st))
        except json.JSONDecodeError as exc:
            raise MapFormatError(f'Invalid JSON: {exc}') from None
    if st.startswith('<'):
        low = st[:4000].lower()
        if '<html' in low or '<!doctype html' in low:
            m = re.search(r'data-mxgraph="([^"]+)"', text)
            if not m:
                raise MapFormatError('HTML file has no embedded draw.io diagram')
            cfg = json.loads(html.unescape(m.group(1)))
            return parse_drawio(_xml(cfg.get('xml') or ''), 'draw.io (HTML)')
        root = _xml(text)
        tag = _local(root.tag)
        if tag in ('mxfile', 'mxGraphModel'):
            return parse_drawio(root)
        if tag == 'svg':
            content = root.get('content') or ''
            if '<mxfile' in content or '<mxGraphModel' in content:
                return parse_drawio(_xml(content), 'draw.io (SVG)')
            raise MapFormatError('This SVG is a plain drawing without network structure. In draw.io export SVG '
                                 'with "Include a copy of my diagram", or upload the .drawio file.')
        if tag == 'graphml':
            return parse_graphml(root)
        if tag == 'gexf':
            return parse_gexf(root)
        if tag == 'lab':
            return parse_eveng(root)
        raise MapFormatError(f'Unsupported XML document <{tag}>. Supported: {SUPPORTED}')
    if ext in ('yml', 'yaml') or re.match(r'^(name|topology|nodes)\s*:', st):
        import yaml
        try:
            return parse_struct(yaml.safe_load(text), 'YAML')
        except yaml.YAMLError as exc:
            raise MapFormatError(f'Invalid YAML: {exc}') from None
    if ext in ('dot', 'gv') or re.match(r'^(strict\s+)?(di)?graph\b[^\n]*\{', st, re.I):
        return parse_dot(text)
    if ext in ('mmd', 'mermaid', 'md') or re.match(r'^(graph|flowchart)\b', st) or '```mermaid' in text:
        return parse_mermaid(text)
    if ext in ('csv', 'tsv', 'txt') or ',' in st.splitlines()[0] or '\t' in st.splitlines()[0]:
        first = st.splitlines()[0]
        delim = '\t' if first.count('\t') > first.count(',') else (';' if first.count(';') > first.count(',') else ',')
        return parse_rows(list(csv.reader(io.StringIO(text), delimiter=delim)), 'CSV' if delim != '\t' else 'TSV')
    raise MapFormatError(f'Unrecognized file format. Supported: {SUPPORTED}')


def fingerprint(topo, interfaces=True):
    """Băm cấu trúc (tên node, link + interface), bỏ qua toạ độ: so sánh 2 sơ đồ có giống nhau không.
    interfaces=False: chỉ tên node + cặp nối (file xuất từ NetBox có thêm interface eth* tự tạo vẫn coi là trùng)."""
    nodes = sorted(n['name'].lower() for n in topo['nodes'])
    end = (lambda d, i: f'{d.lower()}:{i.lower()}') if interfaces else (lambda d, i: d.lower())
    links = sorted('|'.join(sorted([end(l['a'], l['a_if']), end(l['b'], l['b_if'])])) for l in topo['links'])
    return hashlib.sha256(json.dumps([nodes, links]).encode()).hexdigest()
