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
    ('switch', 'Switch', '2196f3', r'switch|\bsw\d*\b|catalyst|nexus|nxos|\bcore[-_]?\d*\b|distribution|\baccess\b|\bl[23]\b|'
                                   r'\bacc[-_]?\d*\b|\bdist[-_]?\d*\b|\bagg[-_]?\d*\b|\btor[-_]?\d*\b|'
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


def _hex_color(v):
    """'#FF0000' / 'ff0000' / '#f00' -> 'ff0000' (Cable.color của NetBox); giá trị khác -> ''."""
    v = (v or '').strip().lstrip('#').lower()
    if re.fullmatch(r'[0-9a-f]{3}', v):
        v = ''.join(ch * 2 for ch in v)
    return v if re.fullmatch(r'[0-9a-f]{6}', v) else ''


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


NAME_MAX = 64                                   # Device.name của NetBox
# Chữ ẩn trong nhãn HTML (draw.io để lại khi dán: màu trong suốt, cỡ chữ 1px, display:none)
HIDDEN_SPAN = re.compile(r'(?is)<(span|font|div)\b[^>]*style="[^"]*(?:rgba\([^)]*,\s*0(?:\.0+)?\s*\)|'
                         r'font-size:\s*[01](?:\.\d+)?px|display:\s*none|visibility:\s*hidden)[^"]*"[^>]*>.*?</\1>')
JUNK_LINE = re.compile(r'%[0-9A-Fa-f]{2}.*%[0-9A-Fa-f]{2}.*%[0-9A-Fa-f]{2}|^[<{\[]|mxGraphModel|mxCell')


def clean_label(value):
    """Nhãn (có thể là HTML của draw.io) -> (tên = dòng đầu, mô tả = các dòng sau).
    Bỏ chữ ẩn và dòng rác (chuỗi URL-encode / XML dán nhầm) - không bao giờ thành tên thiết bị."""
    if not value:
        return '', ''
    text = str(value)
    for _ in range(3):                              # span lồng nhau
        text, n = HIDDEN_SPAN.subn('', text)
        if not n:
            break
    text = re.sub(r'(?i)<br\s*/?>|</?(div|p|li|tr|h\d)\b[^>]*>', '\n', text)     # mở / đóng khối = xuống dòng
    text = html.unescape(re.sub(r'<[^>]+>', '', text)).replace('\xa0', ' ')
    lines = [re.sub(r'\s+', ' ', ln).strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln and not JUNK_LINE.search(ln)]
    if not lines:
        return '', ''
    return lines[0][:NAME_MAX], ' · '.join(lines[1:])[:200]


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
        self.zones = []           # vùng của sơ đồ (khung zone / nhóm): chỉ để vẽ lại, không tạo đối tượng NetBox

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
        name = name[:NAME_MAX]
        key = name.lower()
        if key in self.names:
            n = self.names[key]
            while True:                             # hậu tố -2, -3...; cắt bớt tên để tổng <= 64 ký tự
                n += 1
                suffix = f'-{n}'
                new = name[:NAME_MAX - len(suffix)] + suffix
                if new.lower() not in self.names:
                    break
            self.names[key] = n
            self.warnings.append(f'Duplicate name "{name}" renamed to "{new}"')
            name = new
            self.names[name.lower()] = 1
        else:
            self.names[key] = 1
        n = {'name': name, 'role': guess_role(role_hint, name), 'x': _num(x), 'y': _num(y),
             'description': (description or desc)[:200]}
        self.nodes[nid] = n
        return n

    def link(self, a, b, label='', a_if='', b_if='', color=''):
        na, nb = self.nodes.get(a), self.nodes.get(b)
        if na is None or nb is None or na is nb:
            return
        if len(self.links) >= MAX_LINKS:
            raise MapFormatError(f'Too many links (max {MAX_LINKS})')
        if not (a_if or b_if) and label:
            a_if, b_if = split_ifaces(label)
        self.links.append({'a': na['name'], 'a_if': (a_if or '')[:64], 'b': nb['name'], 'b_if': (b_if or '')[:64],
                           'label': clean_label(label)[0][:100], 'color': _hex_color(color)})

    def result(self):
        if not self.nodes:
            raise MapFormatError(f'No network nodes found in this {self.fmt} file')
        out = {'format': self.fmt, 'nodes': list(self.nodes.values()), 'links': self.links,
               'warnings': self.warnings}
        if self.zones:
            out['zones'] = self.zones
        return out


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


def _pick_page(pages, page):
    """page: '' = trang đầu; số thứ tự (1, 2...) hoặc tên trang (không phân biệt hoa thường / khoảng trắng)."""
    names = ', '.join(f'{i}. "{n.strip() or "(no name)"}"' for i, (n, _) in enumerate(pages, 1))
    page = (page or '').strip()
    if not page:
        return 0
    if page.isdigit() and 1 <= int(page) <= len(pages):
        return int(page) - 1
    for i, (n, _) in enumerate(pages):
        if n.strip().lower() == page.lower():
            return i
    raise MapFormatError(f'Page "{page}" not found. Pages in this file: {names}')


def _style(s):
    out = {}
    for tok in (s or '').split(';'):
        k, sep, v = tok.partition('=')
        if k:
            out[k.strip()] = v.strip() if sep else ''
    return out


class _Box:
    __slots__ = ('id', 'x0', 'y0', 'x1', 'y1')

    def __init__(self, cid, x, y, w, h):
        self.id, self.x0, self.y0, self.x1, self.y1 = cid, x, y, x + (w or 0), y + (h or 0)

    @property
    def cx(self):
        return (self.x0 + self.x1) / 2

    @property
    def cy(self):
        return (self.y0 + self.y1) / 2

    @property
    def area(self):
        return max(self.x1 - self.x0, 1) * max(self.y1 - self.y0, 1)

    @property
    def size(self):
        return max(self.x1 - self.x0, self.y1 - self.y0)

    def contains(self, x, y, margin=0.0):
        return self.x0 - margin <= x <= self.x1 + margin and self.y0 - margin <= y <= self.y1 + margin

    def dist(self, x, y):
        dx = max(self.x0 - x, 0, x - self.x1)
        dy = max(self.y0 - y, 0, y - self.y1)
        return (dx * dx + dy * dy) ** 0.5


def parse_drawio(root, fmt='draw.io', page=''):
    """draw.io -> topology. Hiểu cả sơ đồ "vẽ để trình bày", không chỉ sơ đồ vẽ chuẩn:
      - Thiết bị = hình mạng (icon / ảnh / shape cisco, server, firewall...) hoặc hình thường có nhãn được nối dây.
      - Tên: nhãn của chính hình; icon không có nhãn -> lấy ô chữ rời gần nhất (ưu tiên bên dưới / bên phải).
      - Khung (hình chứa thiết bị: cặp HA, zone, nhóm) KHÔNG phải thiết bị.
      - Đầu dây: dính vào thiết bị -> thiết bị đó; dính vào khung -> thiết bị trong khung gần điểm nối nhất;
        dính vào ô tên -> thiết bị mang tên đó; lơ lửng -> theo toạ độ (trong hình / khung nhỏ nhất chứa điểm /
        thiết bị gần nhất trong ngưỡng).
      - Chú thích (legend): đoạn dây ngắn không nối gì + ô chữ bên cạnh -> nhãn cable theo màu / nét dây.
    """
    pages = _drawio_models(root)
    if not pages:
        raise MapFormatError('draw.io file has no diagram page')
    idx = _pick_page(pages, page)
    b = Builder(fmt)
    if len(pages) > 1:
        others = ', '.join(f'{i}. "{n.strip()}"' for i, (n, _) in enumerate(pages, 1) if i - 1 != idx)
        b.warnings.append(f'{len(pages)} pages: imported page {idx + 1} "{pages[idx][0].strip()}" only '
                          f'(choose another with the "Page" field: {others})')

    # ---------------------------------------------------------------- đọc mọi cell
    cells = {}
    for c in pages[idx][1].iter():
        if _local(c.tag) not in ('mxCell', 'object', 'UserObject'):
            continue
        cell = c if _local(c.tag) == 'mxCell' else next((x for x in c if _local(x.tag) == 'mxCell'), None)
        if cell is None:
            continue
        cid = c.get('id') or cell.get('id')
        label = c.get('label') if _local(c.tag) != 'mxCell' else c.get('value')
        geo = next((g for g in cell if _local(g.tag) == 'mxGeometry'), None)
        pts = {}
        if geo is not None:
            for mp in geo:
                if _local(mp.tag) == 'mxPoint' and mp.get('as') in ('sourcePoint', 'targetPoint'):
                    pts[mp.get('as')] = (_num(mp.get('x')) or 0.0, _num(mp.get('y')) or 0.0)
                elif _local(mp.tag) == 'Array' and mp.get('as') == 'points':
                    pts['points'] = [(_num(q.get('x')) or 0.0, _num(q.get('y')) or 0.0) for q in mp
                                     if _local(q.tag) == 'mxPoint']
        cells[cid] = {'id': cid, 'parent': cell.get('parent'), 'style': cell.get('style') or '',
                      'value': label or '', 'vertex': cell.get('vertex') == '1', 'edge': cell.get('edge') == '1',
                      'source': cell.get('source'), 'target': cell.get('target'), 'pts': pts,
                      'x': _num(geo.get('x')) if geo is not None else None,
                      'y': _num(geo.get('y')) if geo is not None else None,
                      'w': _num(geo.get('width')) if geo is not None else None,
                      'h': _num(geo.get('height')) if geo is not None else None,
                      'tooltip': c.get('tooltip') or ''}

    def offset(cid):
        """Toạ độ gốc của hệ toạ độ cell con (cộng dồn vị trí các vertex cha)."""
        x = y = 0.0
        seen = set()
        while cid in cells and cid not in seen:
            seen.add(cid)
            c = cells[cid]
            if c['edge'] or not c['vertex']:
                break
            x += c['x'] or 0
            y += c['y'] or 0
            cid = c['parent']
        return x, y

    boxes = {}
    for c in cells.values():
        if c['vertex'] and c['id'] not in ('0', '1'):
            px, py = offset(c['parent'])
            boxes[c['id']] = _Box(c['id'], px + (c['x'] or 0), py + (c['y'] or 0), c['w'] or 0, c['h'] or 0)

    # ---------------------------------------------------------------- phân loại vertex
    edge_labels = {}
    icons, plains, texts, frames = [], [], [], []
    for c in cells.values():
        if not c['vertex'] or c['id'] not in boxes:
            continue
        if c['parent'] in cells and cells[c['parent']]['edge']:
            edge_labels.setdefault(c['parent'], []).append(c['value'])
            continue
        s, st = c['style'], _style(c['style'])
        name, _ = clean_label(c['value'])
        if 'edgeLabel' in st or s.startswith('text;') or 'text' in st or \
                (st.get('fillColor') == 'none' and st.get('strokeColor') == 'none'):
            if name:
                texts.append(c['id'])
            continue
        if 'swimlane' in s or 'group' in st or st.get('container') == '1':
            frames.append(c['id'])
        elif NETWORK_SHAPE.search(s):
            icons.append(c['id'])
        else:
            plains.append(c['id'])

    # hình thường chứa thiết bị (icon hoặc hình có nhãn) / chứa hình khác -> khung, không phải thiết bị
    def inside(inner, outer):
        a, o = boxes[inner], boxes[outer]
        return inner != outer and o.contains(a.cx, a.cy) and a.area < o.area

    for pid in list(plains):
        if any(inside(i, pid) for i in icons) or any(inside(q, pid) for q in plains if q != pid):
            plains.remove(pid)
            frames.append(pid)
    plains = [pid for pid in plains if clean_label(cells[pid]['value'])[0]]       # hình thường không nhãn: trang trí

    # ---------------------------------------------------------------- tên cho icon không nhãn: ô chữ rời gần nhất
    name_of, text_owner = {}, {}
    label_src = {c: cells[c]['value'] for c in icons + plains}       # nhãn đầy đủ: dòng 2+ = mô tả (IP, model...)
    for iid in icons:
        name_of[iid] = clean_label(cells[iid]['value'])[0]
    unnamed = [i for i in icons if not name_of[i]]
    pairs = []
    for iid in unnamed:
        bx = boxes[iid]
        limit = max(60.0, 0.6 * bx.size)
        for tid in texts:
            tb = boxes[tid]
            d = bx.dist(tb.cx, tb.cy)
            if tb.cy < bx.y0:                       # chữ nằm trên icon: kém ưu tiên hơn chữ bên dưới / bên phải
                d += 0.5 * (bx.y1 - bx.y0)
            if d <= limit:
                pairs.append((d, iid, tid))
    for d, iid, tid in sorted(pairs, key=lambda t: t[0]):
        if not name_of[iid] and tid not in text_owner:
            name_of[iid] = clean_label(cells[tid]['value'])[0]
            text_owner[tid] = iid
            label_src[iid] = cells[tid]['value']
    named_from_text = len(text_owner)

    # ---------------------------------------------------------------- dò đầu dây
    devs = icons + plains
    for pid in plains:
        name_of[pid] = clean_label(cells[pid]['value'])[0]
    sizes = sorted(boxes[d].size for d in devs) or [100.0]
    snap = max(40.0, 0.6 * sizes[len(sizes) // 2])      # ngưỡng "gần" = 60% kích thước thiết bị điển hình
    members = {}
    for fid in frames + [p for p in boxes if p not in devs and p not in frames and p not in texts]:
        members[fid] = [d for d in devs if inside(d, fid)]
    big = max(3, len(devs) // 2)                        # khung chứa quá nửa sơ đồ (khung trang / zone lớn): không dò

    def nearest(cands, x, y, limit=None):
        best = min(cands, key=lambda d: boxes[d].dist(x, y), default=None)
        if best is None or (limit is not None and boxes[best].dist(x, y) > limit):
            return None
        return best

    def at_point(x, y):
        hit = [d for d in devs if boxes[d].contains(x, y, 8)]
        if hit:
            return nearest(hit, x, y), 'shape'
        for tid, iid in text_owner.items():
            if boxes[tid].contains(x, y, 8):
                return iid, 'label'
        holders = sorted((f for f in members if boxes[f].contains(x, y, 15)), key=lambda f: boxes[f].area)
        if holders and members[holders[0]] and len(members[holders[0]]) <= big:
            return nearest(members[holders[0]], x, y), 'frame'
        return nearest(devs, x, y, snap), 'near'

    def attach_point(c, end, other_xy):
        """Điểm nối trên hình đích (exitX/entryX của style) / điểm mxPoint / điểm gần đầu kia nhất."""
        st = _style(c['style'])
        tid = c['source' if end == 'a' else 'target']
        kx, ky = ('exitX', 'exitY') if end == 'a' else ('entryX', 'entryY')
        if tid in boxes and kx in st and ky in st:
            bx = boxes[tid]
            return bx.x0 + _num(st[kx]) * (bx.x1 - bx.x0), bx.y0 + _num(st[ky]) * (bx.y1 - bx.y0)
        pt = c['pts'].get('sourcePoint' if end == 'a' else 'targetPoint')
        if pt and (tid not in boxes or boxes[tid].contains(*pt, 30)):
            return pt
        return other_xy

    def resolve(c, end):
        tid = c['source' if end == 'a' else 'target']
        way = c['pts'].get('points') or []
        other = c['pts'].get('targetPoint' if end == 'a' else 'sourcePoint')
        near_xy = (way[0] if end == 'a' else way[-1]) if way else other
        seen = set()
        cur = tid
        while cur and cur in cells and cur not in seen:   # đầu dây dính vào hình con (cổng) -> leo lên
            seen.add(cur)
            if cur in devs:
                return cur, 'shape'
            if cur in text_owner:
                return text_owner[cur], 'label'
            if cur in members:
                break
            cur = cells[cur]['parent']
        if tid in members and members[tid] and len(members[tid]) <= big:
            xy = attach_point(c, end, near_xy)
            if xy is None:
                xy = (boxes[tid].cx, boxes[tid].cy)
            return nearest(members[tid], *xy), 'frame'
        xy = attach_point(c, end, None)
        if xy is None:
            return None, ''
        return at_point(*xy)

    def raw_end(c, end):
        tid = c['source' if end == 'a' else 'target']
        xy = attach_point(c, end, None)
        if xy is None and tid in boxes:
            xy = (boxes[tid].cx, boxes[tid].cy)
        return xy

    def is_divider(c):
        """Đường kẻ trang trí: hai đầu nằm trên hai cạnh đối diện của CÙNG một hình (kẻ ngang / dọc chia khung)."""
        p1, p2 = raw_end(c, 'a'), raw_end(c, 'b')
        if not p1 or not p2:
            return False
        for bid, bx in boxes.items():
            # sai số vẽ tay: 25px, khung lớn tới 3% cạnh ngắn (tối đa 50px)
            m = min(50.0, max(25.0, 0.03 * min(bx.x1 - bx.x0, bx.y1 - bx.y0)))
            if bid in devs or not (bx.contains(*p1, m) and bx.contains(*p2, m)):
                continue
            on = lambda p: (abs(p[0] - bx.x0) <= m, abs(p[0] - bx.x1) <= m, abs(p[1] - bx.y0) <= m, abs(p[1] - bx.y1) <= m)
            a, z = on(p1), on(p2)
            if (a[0] and z[1]) or (a[1] and z[0]) or (a[2] and z[3]) or (a[3] and z[2]):
                return True
        return False

    edges = [c for c in cells.values() if c['edge']]
    dividers = [c for c in edges if is_divider(c)]
    edges = [c for c in edges if c not in dividers]
    resolved, unresolved, by_frame, by_pos, same = [], [], 0, 0, 0
    for c in edges:
        (a, how_a), (z, how_z) = resolve(c, 'a'), resolve(c, 'b')
        if a and z and a != z:
            resolved.append((c, a, z))
            by_frame += 'frame' in (how_a, how_z)
            by_pos += bool({how_a, how_z} & {'near', 'label'}) or (not c['source'] or not c['target'])
        elif a and z:
            same += 1
        else:
            unresolved.append(c)

    # ---------------------------------------------------------------- chú thích: màu / nét dây -> ý nghĩa
    def line_key(c):
        st = _style(c['style'])
        return (st.get('strokeColor', '').lower(), st.get('dashed', '0') == '1', st.get('shape', ''))

    legend, legend_txt = {}, set()
    for c in unresolved:
        p1, p2 = c['pts'].get('sourcePoint'), c['pts'].get('targetPoint')
        if not p1 or not p2 or abs(p1[0] - p2[0]) + abs(p1[1] - p2[1]) > 250:
            continue
        ly, lx = (p1[1] + p2[1]) / 2, max(p1[0], p2[0])
        cand = [t for t in texts if t not in text_owner and abs(boxes[t].cy - ly) < 40
                and -20 < boxes[t].x0 - lx < 200]
        if cand:
            t = min(cand, key=lambda t: boxes[t].x0 - lx)
            legend.setdefault(line_key(c), clean_label(cells[t]['value'])[0])
            legend_txt.add(t)
    legend_ids = {c['id'] for c in unresolved if line_key(c) in legend and c['pts'].get('sourcePoint')
                  and not c['source'] and not c['target']}

    # ---------------------------------------------------------------- dựng node / link
    connected = {d for _, a, z in resolved for d in (a, z)}
    dropped = [name_of[p] for p in plains if p not in connected] if icons else []
    for d in devs:
        if d in plains and icons and d not in connected:
            continue                                  # hình thường không nối dây trong sơ đồ có icon: chú thích
        bx = boxes[d]
        hint = cells[d]['style'] + ' ' + name_of[d]
        desc = clean_label(label_src.get(d, ''))[1]
        b.node(d, name_of[d], role_hint=cells[d]['style'], x=bx.cx, y=bx.cy,
               description=' · '.join(x for x in (desc, clean_label(cells[d]['tooltip'])[0]) if x))
        b.nodes[d]['role'] = guess_role(hint, b.nodes[d]['name'])
    for c, a, z in resolved:
        label = c['value'] or ' '.join(clean_label(v)[0] for v in edge_labels.get(c['id'], []))
        n_before = len(b.links)
        b.link(a, z, label, color=_style(c['style']).get('strokeColor', ''))   # màu dây giữ nguyên như bản vẽ
        if len(b.links) > n_before and not b.links[-1]['label'] and line_key(c) in legend:
            b.links[-1]['label'] = legend[line_key(c)][:100]

    # ---------------------------------------------------------------- vùng: khung chứa thiết bị + hình ghi chú bị bỏ
    # Giữ toạ độ / màu / nét để bản đồ NetBox vẽ lại đúng các zone như bản vẽ. Tên vùng: nhãn của khung, không có thì
    # ô chữ rời cao nhất nằm trong khung (hoặc sát mép trên) mà chưa là tên thiết bị / chú thích.
    kept = [d for d in devs if d in b.nodes]
    zone_ids = [f for f, m in members.items() if f not in devs and any(d in b.nodes for d in m)]
    zone_ids += [p for p in plains if p not in b.nodes]
    used_txt = set(text_owner) | legend_txt
    for f in sorted(set(zone_ids), key=lambda f: -boxes[f].area):
        bx, st = boxes[f], _style(cells[f]['style'])
        if bx.x1 - bx.x0 < 10 or bx.y1 - bx.y0 < 10:
            continue
        name = clean_label(cells[f]['value'])[0]
        inner = [z for z in zone_ids if z != f and inside(z, f)]
        if not name:
            cand = [t for t in texts if t not in used_txt and bx.x0 <= boxes[t].cx <= bx.x1
                    and bx.y0 - 30 <= boxes[t].cy <= bx.y1
                    and not any(boxes[z].contains(boxes[t].cx, boxes[t].cy) for z in inner)]
            if cand:
                t = min(cand, key=lambda t: boxes[t].y0)
                name = clean_label(cells[t]['value'])[0]
                used_txt.add(t)
        dup = False
        for z in b.zones:                             # khung vẽ chồng 2 lần (copy lệch vài px): giữ 1
            ix = max(0, min(bx.x1, z['x'] + z['w']) - max(bx.x0, z['x']))
            iy = max(0, min(bx.y1, z['y'] + z['h']) - max(bx.y0, z['y']))
            if ix * iy > 0.85 * max(bx.area, z['w'] * z['h']):
                dup = True
                break
        if dup:
            continue
        mem = [b.nodes[d]['name'] for d in members.get(f, []) if d in b.nodes]
        if not name and len(kept) > 3 and len(mem) > 0.9 * len(kept):
            continue                                  # khung bao cả trang, không tên: viền trang trí
        color = lambda k: _hex_color(st.get(k, '')) if st.get(k, '') not in ('none', '') else ''
        swim = 'swimlane' in cells[f]['style']
        b.zones.append({
            'name': name[:100], 'x': round(bx.x0, 1), 'y': round(bx.y0, 1),
            'w': round(bx.x1 - bx.x0, 1), 'h': round(bx.y1 - bx.y0, 1),
            'fill': color('swimlaneFillColor' if swim and 'swimlaneFillColor' in st else 'fillColor')
            or ('' if 'fillColor' in st else 'ffffff'),
            'stroke': color('strokeColor') or ('' if 'strokeColor' in st else '000000'),
            'dashed': st.get('dashed') == '1', 'rounded': st.get('rounded') == '1',
            'opacity': max(0, min(100, int(_num(st.get('opacity')) or 100))),
            'kind': 'zone' if mem else 'box', 'members': mem[:200]})
        if len(b.zones) >= 300:
            break

    # ---------------------------------------------------------------- báo cáo cho trang xem trước
    if b.zones:
        named = [z['name'] for z in b.zones if z['name'] and z['kind'] == 'zone']
        b.warnings.append(f'{len(b.zones)} area(s) kept for the map drawing (not NetBox objects)'
                          + (': ' + ', '.join(named[:15]) + (' …' if len(named) > 15 else '') if named else ''))
    if named_from_text:
        b.warnings.append(f'{named_from_text} unlabeled icon(s) named from the nearest text box')
    if by_frame:
        b.warnings.append(f'{by_frame} connector(s) end on a group box (HA pair / zone): matched to the device in '
                          'that box closest to the connection point - check them in the preview')
    if by_pos:
        b.warnings.append(f'{by_pos} connector(s) not glued to a shape: matched by position')
    if dividers:
        b.warnings.append(f'{len(dividers)} divider line(s) across a box ignored (decoration, not cables)')
    if same:
        b.warnings.append(f'{same} connector(s) have both ends on the same device: skipped')
    if legend:
        b.warnings.append('Legend used for cable labels: ' + '; '.join(sorted(set(legend.values()))))
    if dropped:
        b.warnings.append(f'{len(dropped)} labeled box(es) without connections ignored (not network devices): '
                          + ', '.join(sorted(set(dropped))[:20]))
    lost = [c['id'] for c in unresolved if c['id'] not in legend_ids]
    if lost:
        b.warnings.append(f'{len(lost)} connector(s) could not be matched to two devices and were skipped: '
                          + ', '.join(lost[:15]) + (' …' if len(lost) > 15 else ''))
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


def parse(data, filename='', page=''):
    """bytes + tên file -> topology. Lỗi -> MapFormatError (thông báo cho người dùng).
    page: trang cần nhập của draw.io (số thứ tự hoặc tên; trống = trang đầu)."""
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
            return parse_drawio(_xml(xml), 'draw.io (PNG)', page)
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
            return parse_drawio(_xml(cfg.get('xml') or ''), 'draw.io (HTML)', page)
        root = _xml(text)
        tag = _local(root.tag)
        if tag in ('mxfile', 'mxGraphModel'):
            return parse_drawio(root, page=page)
        if tag == 'svg':
            content = root.get('content') or ''
            if '<mxfile' in content or '<mxGraphModel' in content:
                return parse_drawio(_xml(content), 'draw.io (SVG)', page)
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
