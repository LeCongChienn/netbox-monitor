"""Lệnh quản trị chạy MỘT lần với token admin (env NETBOX_ADMIN_TOKEN — không lưu lại ở đâu).

bootstrap   : custom field, tag, cluster type, manufacturer, device role, user sync-bot + quyền tối thiểu + token.
devicetypes : nạp device type (kèm interface / PSU / bay template) từ bản clone netbox-community/devicetype-library.
Cả hai đều idempotent: đối tượng đã có thì giữ nguyên, không xoá gì.
"""
import logging
import os
import re
import secrets as pysecrets
from datetime import datetime, timedelta, timezone

import yaml

from .netbox import NetBox, NetBoxError
from .reconcile import slugify
from .safety import CircuitBreaker

log = logging.getLogger('collector.admin')

DEVICE, VM, CLUSTER, IFACE = 'dcim.device', 'virtualization.virtualmachine', 'virtualization.cluster', 'dcim.interface'
CUSTOM_FIELDS = [
    {'name': 'last_seen', 'label': 'Last seen', 'type': 'datetime', 'object_types': [DEVICE, VM],
     'description': 'Lần cuối inventory collector thấy đối tượng ở nguồn (vCenter / Proxmox / BMC)',
     'ui_editable': 'no', 'group_name': 'Inventory sync', 'weight': 900},
    {'name': 'sync_source', 'label': 'Sync source', 'type': 'text', 'object_types': [DEVICE, VM, CLUSTER],
     'description': 'Nguồn đồng bộ, vd vcenter:vc01,redfish:10.0.0.11', 'ui_editable': 'no',
     'group_name': 'Inventory sync', 'weight': 901},
    {'name': 'uplink_switch', 'label': 'Uplink switch', 'type': 'text', 'object_types': [IFACE],
     'description': 'Switch nối tới cổng này (LLDP từ BMC)', 'ui_editable': 'yes', 'ui_visible': 'if-set',
     'group_name': 'Inventory sync', 'weight': 902},
    {'name': 'uplink_port', 'label': 'Uplink port', 'type': 'text', 'object_types': [IFACE],
     'description': 'Cổng switch nối tới cổng này (LLDP từ BMC)', 'ui_editable': 'yes', 'ui_visible': 'if-set',
     'group_name': 'Inventory sync', 'weight': 903},
]
TAGS = [('auto-sync', 'Auto-sync', '2196f3', 'Đối tượng do inventory collector quản lý trường kỹ thuật'),
        ('needs-review', 'Needs review', 'ff9800', 'Collector tạo mới — người cần rà soát site/rack/role/tenant'),
        ('stale', 'Stale', '9e9e9e', 'Collector không thấy ở nguồn N lần liên tiếp (không xoá tự động)')]
CLUSTER_TYPES = [('VMware vSphere', 'vmware-vsphere'), ('Proxmox VE', 'proxmox-ve')]
MANUFACTURERS = ['Dell', 'HPE', 'Lenovo']
ROLES = [('Server', 'server', '2196f3'), ('Blade chassis', 'blade-chassis', '3f51b5')]

READ_TYPES = ['dcim.site', 'dcim.location', 'dcim.rack', 'dcim.devicerole', 'dcim.platform', 'tenancy.tenant',
              'extras.tag', 'extras.customfield', 'virtualization.clustertype', 'virtualization.clustergroup']
WRITE_TYPES = ['dcim.manufacturer', 'dcim.devicetype', 'dcim.device', 'dcim.interface', 'dcim.macaddress',
               'dcim.inventoryitem', 'dcim.devicebay', 'dcim.cable', 'ipam.ipaddress', 'ipam.vlan', 'ipam.vlangroup',
               'virtualization.cluster', 'virtualization.virtualmachine', 'virtualization.vminterface',
               'virtualization.virtualdisk']
BOT = 'sync-bot'


def _admin(cfg):
    tok = os.environ.get('NETBOX_ADMIN_TOKEN')
    if not tok:
        raise SystemExit('cần biến môi trường NETBOX_ADMIN_TOKEN (token admin tạm, xoá sau khi bootstrap)')
    return NetBox(cfg['netbox']['url'], tok, CircuitBreaker(), verify=cfg['netbox'].get('verify_tls', True))


def _ensure(nb, endpoint, lookup, data, label):
    cur = nb.first(endpoint, **lookup)
    if cur:
        print(f'[OK] {label} đã có')
        return cur
    obj = nb.create(endpoint, data)
    print(f'[NEW] {label}')
    return obj


def bootstrap(cfg, args):
    nb = _admin(cfg)
    print(f"NetBox {nb.status().get('netbox-version')} — bootstrap inventory collector")
    for cf in CUSTOM_FIELDS:
        cur = nb.first('extras/custom-fields/', name=cf['name'])
        if cur:
            need = sorted(set(cf['object_types']) - set(cur.get('object_types') or []))
            if need:
                nb.update('extras/custom-fields/', cur['id'], {'object_types': sorted(set(cur['object_types']) | set(need))})
                print(f'[UPD] custom field {cf["name"]}: thêm {need}')
            else:
                print(f'[OK] custom field {cf["name"]} đã có')
        else:
            nb.create('extras/custom-fields/', {'required': False, 'filter_logic': 'loose', **cf})
            print(f'[NEW] custom field {cf["name"]}')
    for slug, name, color, desc in TAGS:
        _ensure(nb, 'extras/tags/', {'slug': slug}, {'name': name, 'slug': slug, 'color': color, 'description': desc},
                f'tag {slug}')
    for name, slug in CLUSTER_TYPES:
        _ensure(nb, 'virtualization/cluster-types/', {'slug': slug}, {'name': name, 'slug': slug}, f'cluster type {slug}')
    for name in MANUFACTURERS:
        _ensure(nb, 'dcim/manufacturers/', {'slug': slugify(name)}, {'name': name, 'slug': slugify(name)},
                f'manufacturer {name}')
    for name, slug, color in ROLES:
        _ensure(nb, 'dcim/device-roles/', {'slug': slug}, {'name': name, 'slug': slug, 'color': color}, f'role {slug}')

    # ---------------------------------------------------------------- user sync-bot (không đăng nhập web được)
    user = nb.first('users/users/', username=BOT)
    if not user:
        user = nb.create('users/users/', {'username': BOT, 'password': pysecrets.token_urlsafe(48),
                                          'first_name': 'Inventory', 'last_name': 'collector', 'is_active': True})
        print(f'[NEW] user {BOT} (mật khẩu ngẫu nhiên không lưu — chỉ dùng token)')
    else:
        print(f'[OK] user {BOT} đã có')
    perms = {
        f'{BOT}: read': {'actions': ['view'], 'object_types': sorted(set(READ_TYPES + WRITE_TYPES))},
        f'{BOT}: write (no delete)': {'actions': ['add', 'change'], 'object_types': WRITE_TYPES},
        # nhận lệnh chạy từ giao diện NetBox (Monitor -> Inventory sync), gửi kết quả về
        f'{BOT}: control': {'actions': ['view', 'change'], 'object_types': ['netbox_monitor.inventoryrun']},
    }
    for name, p in perms.items():
        cur = nb.first('users/permissions/', name=name)
        data = {'name': name, 'enabled': True, 'users': [user['id']], **p,
                'description': 'Inventory collector — tạo bởi bootstrap. Không có quyền delete.'}
        if cur:
            nb.update('users/permissions/', cur['id'], data)
            print(f'[UPD] permission "{name}"')
        else:
            nb.create('users/permissions/', data)
            print(f'[NEW] permission "{name}"')

    if args.no_token:
        return 0
    expires = datetime.now(timezone.utc) + timedelta(days=args.expires_days)
    data = {'user': user['id'], 'write_enabled': True, 'description': 'inventory collector (bootstrap)',
            'expires': expires.isoformat(timespec='seconds')}
    if args.allowed_ips:
        data['allowed_ips'] = [x.strip() for x in args.allowed_ips.split(',') if x.strip()]
    tok = nb.create('users/tokens/', data)
    plain = tok.get('token')
    if not plain:
        print('[FAIL] NetBox không trả plaintext token')
        return 1
    if tok.get('version') == 2 and not plain.startswith('nbt_'):
        plain = f"nbt_{tok['key']}.{plain}"          # token v2 đầy đủ = nbt_<key>.<secret>

    os.makedirs(os.path.dirname(args.token_out) or '.', mode=0o700, exist_ok=True)
    fd = os.open(args.token_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as fh:
        fh.write(plain + '\n')
    print(f'[NEW] token #{tok["id"]} cho {BOT}, hết hạn {expires:%Y-%m-%d} -> {args.token_out} '
          '(quyền 600; không in ra màn hình)')
    print('      Chuyển nó vào secret của collector (secrets/netbox_token) rồi xoá file này. Xoá token admin tạm.')
    return 0


# ==================================================================== devicetype-library
TEMPLATES = [  # (khoá YAML, endpoint, các trường được phép)
    ('interfaces', 'dcim/interface-templates/', ('name', 'label', 'type', 'mgmt_only', 'enabled', 'poe_mode', 'poe_type',
                                                 'description')),
    ('console-ports', 'dcim/console-port-templates/', ('name', 'label', 'type', 'description')),
    ('console-server-ports', 'dcim/console-server-port-templates/', ('name', 'label', 'type', 'description')),
    ('power-ports', 'dcim/power-port-templates/', ('name', 'label', 'type', 'maximum_draw', 'allocated_draw',
                                                   'description')),
    ('device-bays', 'dcim/device-bay-templates/', ('name', 'label', 'description')),
    ('module-bays', 'dcim/module-bay-templates/', ('name', 'label', 'position', 'description')),
]
DT_FIELDS = ('model', 'slug', 'part_number', 'u_height', 'is_full_depth', 'airflow', 'weight', 'weight_unit',
             'subdevice_role', 'comments', 'exclude_from_utilization')


def devicetypes(cfg, args):
    nb = _admin(cfg)
    base = os.path.join(args.library, 'device-types')
    if not os.path.isdir(base):
        raise SystemExit(f'không thấy {base} (git clone https://github.com/netbox-community/devicetype-library)')
    rx = re.compile(args.match, re.I) if args.match else None
    total = new = 0
    for vendor in args.vendor:
        vdir = os.path.join(base, vendor)
        if not os.path.isdir(vdir):
            print(f'[FAIL] không có thư mục {vdir}')
            continue
        for fn in sorted(os.listdir(vdir)):
            if not fn.endswith(('.yaml', '.yml')):
                continue
            with open(os.path.join(vdir, fn), encoding='utf-8') as fh:
                d = yaml.safe_load(fh) or {}
            if rx and not rx.search(d.get('model', '')):
                continue
            total += 1
            mfr = nb.first('dcim/manufacturers/', name__ie=d['manufacturer']) or nb.first(
                'dcim/manufacturers/', slug=slugify(d['manufacturer']))
            dt = mfr and nb.first('dcim/device-types/', manufacturer_id=mfr['id'], slug=d['slug'])
            if dt:
                print(f'[OK] {d["manufacturer"]} {d["model"]}')
                continue
            ncomp = sum(len(d.get(k) or []) for k, _, _ in TEMPLATES)
            print(f'[{"NEW" if args.apply else "PLAN"}] {d["manufacturer"]} {d["model"]} ({ncomp} template)')
            if not args.apply:
                continue
            if not mfr:
                mfr = nb.create('dcim/manufacturers/', {'name': d['manufacturer'], 'slug': slugify(d['manufacturer'])})
            data = {k: d[k] for k in DT_FIELDS if d.get(k) is not None}
            if 'weight' in data and 'weight_unit' not in data:
                data.pop('weight')
            data['manufacturer'] = mfr['id']
            try:
                dt = nb.create('dcim/device-types/', data)
                for key, ep, fields in TEMPLATES:
                    for c in d.get(key) or []:
                        nb.create(ep, {'device_type': dt['id'], **{f: c[f] for f in fields if f in c}})
                new += 1
            except NetBoxError as exc:
                print(f'   [FAIL] {exc}')
    print(f'Khớp {total} model, tạo mới {new}{"" if args.apply else " (chạy lại với --apply để ghi)"}')
    return 0
