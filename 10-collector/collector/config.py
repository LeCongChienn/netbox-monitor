"""Đọc config.yaml + secret.

Secret KHÔNG nằm trong config/code/NetBox: config chỉ ghi TÊN biến môi trường (`*_env`) hoặc tên mục keyring
(`*_keyring: "service/username"`). Thứ tự: biến môi trường -> file `/run/secrets/<tên biến viết thường>` -> keyring.
"""
import os
import re

import yaml

POLICY_KEYS = {
    # tự áp dụng (an toàn) — "auto"; chờ duyệt — "review"; bỏ hẳn — "off"
    'manufacturer_create': 'auto',
    'device_create': 'review',       # thiết bị mới (server / chassis)
    'device_update': 'auto',         # last_seen, sync_source, OOB IP, cluster của host
    'inventory': 'auto',             # CPU / disk / PSU (inventory item)
    'interface': 'auto',             # NIC + MAC + uplink LLDP (custom field)
    'ip': 'auto',                    # IP BMC / IP VM
    'cluster_create': 'review',
    'vlan': 'auto',
    'vm_create': 'auto',             # VM mới: tạo + gắn tag needs-review
    'vm_update': 'auto',             # vMotion đổi host, đổi vCPU/RAM, đổi tên, trạng thái nguồn
    'vm_disk': 'auto',
    'bay_assign': 'review',          # lắp blade vào khe chassis
    'cable': 'off',                  # off | review — chỉ đề xuất khi switch đã có trong NetBox
    'stale': 'auto',                 # gắn tag stale sau N lần không thấy (không bao giờ xoá)
}

DEFAULTS = {
    'netbox': {'url': 'http://netbox-web', 'token_env': 'NETBOX_TOKEN', 'verify_tls': True, 'timeout': 30},
    'run': {'dry_run': True, 'stale_after': 3, 'state_dir': '/data', 'exclude': [], 'max_workers': 2},
    'defaults': {'site': None, 'server_role': 'server', 'chassis_role': 'blade-chassis', 'vm_role': None,
                 'tenant': None},
    'sources': {'vcenter': [], 'proxmox': [], 'redfish': {'defaults': {}, 'targets': []}, 'chassis': []},
}


class ConfigError(Exception):
    pass


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load(path):
    with open(path, encoding='utf-8') as fh:
        raw = yaml.safe_load(fh) or {}
    cfg = _merge(DEFAULTS, raw)
    cfg['policy'] = {**POLICY_KEYS, **(raw.get('policy') or {})}
    bad = {k: v for k, v in cfg['policy'].items() if k not in POLICY_KEYS or v not in ('auto', 'review', 'off')}
    if bad:
        raise ConfigError(f'policy không hợp lệ: {bad} (giá trị: auto | review | off)')
    if os.environ.get('NETBOX_URL'):
        cfg['netbox']['url'] = os.environ['NETBOX_URL']
    cfg['_exclude'] = [re.compile(p, re.I) for p in cfg['run'].get('exclude') or []]
    rf = cfg['sources'].get('redfish') or {}
    if isinstance(rf, list):                       # cho phép viết gọn: redfish: [ {...}, ... ]
        rf = {'defaults': {}, 'targets': rf}
    cfg['sources']['redfish'] = {'defaults': rf.get('defaults') or {}, 'targets': rf.get('targets') or []}
    for t in cfg['sources']['redfish']['targets']:
        for k, v in cfg['sources']['redfish']['defaults'].items():
            t.setdefault(k, v)
    _validate(cfg)
    return cfg


def _validate(cfg):
    seen = set()
    for kind in ('vcenter', 'proxmox', 'chassis'):
        for t in cfg['sources'].get(kind) or []:
            if not t.get('name') or not (t.get('url') or t.get('address')):
                raise ConfigError(f'sources.{kind}: mỗi mục cần name và url/address: {t}')
            if t['name'] in seen:
                raise ConfigError(f'tên nguồn trùng: {t["name"]}')
            seen.add(t['name'])
    for t in cfg['sources']['redfish']['targets']:
        if not t.get('address'):
            raise ConfigError(f'sources.redfish.targets: thiếu address: {t}')
        t.setdefault('name', t['address'])


def excluded(cfg, *values):
    """Đối tượng nằm trong danh sách loại trừ (tên, serial, IP...)."""
    return any(p.search(str(v)) for p in cfg['_exclude'] for v in values if v)


def secret(spec, key):
    """Lấy secret theo khai báo trong config: <key>_env, <key>_file hoặc <key>_keyring."""
    env = spec.get(f'{key}_env')
    if env:
        if os.environ.get(env):
            return os.environ[env]
        path = f'/run/secrets/{env.lower()}'
        if os.path.isfile(path):
            with open(path, encoding='utf-8') as fh:
                return fh.read().strip()
    path = spec.get(f'{key}_file')
    if path and os.path.isfile(path):
        with open(path, encoding='utf-8') as fh:
            return fh.read().strip()
    kr = spec.get(f'{key}_keyring')
    if kr:
        try:
            import keyring
            service, _, user = kr.partition('/')
            val = keyring.get_password(service, user)
            if val:
                return val
        except ImportError:
            raise ConfigError('cần cài python-keyring để dùng *_keyring') from None
    raise ConfigError(f'không tìm thấy secret "{key}" cho {spec.get("name") or spec.get("address")} '
                      f'(khai báo {key}_env / {key}_file / {key}_keyring)')


def netbox_token(cfg):
    spec = {'name': 'netbox', 'token_env': cfg['netbox'].get('token_env', 'NETBOX_TOKEN'),
            'token_file': cfg['netbox'].get('token_file')}
    return secret(spec, 'token')
