"""Chế độ daemon: nhận lệnh từ giao diện NetBox (Monitor -> Inventory sync).

Mỗi POLL giây: POST /api/plugins/monitor/inventory/claim/ (heartbeat + nhận lần chạy đang chờ + cấu hình nguồn,
chính sách, quyết định duyệt). Có việc thì thu thập CHỈ ĐỌC, đối chiếu, ghi NetBox (nếu mode apply), rồi POST kết
quả về .../runs/<id>/result/. Chỉ có kết nối RA từ collector; NetBox không gọi được vào collector.
Mật khẩu nguồn KHÔNG đi qua NetBox: claim chỉ trả TÊN secret, giá trị đọc từ /run/secrets/<tên viết thường>.
"""
import logging
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import __version__, store
from . import config as C
from .netbox import NetBoxError
from .reconcile import Reconciler
from .safety import AuthError, CircuitBreaker, SafetyError

log = logging.getLogger('collector.daemon')
CLAIM = 'plugins/monitor/inventory/claim/'
RESULT = 'plugins/monitor/inventory/runs/{}/result/'
KIND_MAP = {'vcenter': 'vcenter', 'proxmox': 'proxmox', 'redfish': 'redfish', 'chassis_redfish': 'chassis',
            'chassis_oneview': 'chassis'}


def _url(addr, port, default_scheme='https'):
    url = addr if '://' in addr else f'{default_scheme}://{addr}'
    parts = urlsplit(url)
    if port and not parts.port:
        url = f'{parts.scheme}://{parts.hostname}:{port}{parts.path}'
    return url.rstrip('/')


def to_target(s):
    """InventorySource (JSON từ NetBox) -> target của driver nguồn."""
    kind = s['kind']
    t = {'_id': s['id'], 'name': s['name'], 'verify_tls': bool(s.get('verify_tls', True)),
         'timeout': int(s.get('timeout') or 20), 'delay': float(s.get('delay') or 0.5)}
    if s.get('site'):
        t['site'] = s['site']
    secret = s.get('password_secret') or ''
    addr = (s.get('address') or '').strip()
    if kind == 'vcenter':
        t.update(url=_url(addr, s.get('port')), username=s.get('username'), password_env=secret)
    elif kind == 'proxmox':
        t.update(url=_url(addr, s.get('port') or 8006), token_id=s.get('token_id'), token_secret_env=secret,
                 guest_agent=bool(s.get('guest_agent')))
    elif kind in ('redfish', 'chassis_redfish'):
        parts = urlsplit(addr if '://' in addr else f'https://{addr}')
        t.update(address=parts.hostname or addr, scheme=parts.scheme or 'https', username=s.get('username'),
                 password_env=secret)
        if parts.port or s.get('port'):
            t['port'] = parts.port or s.get('port')
        if kind == 'chassis_redfish':
            t.update(kind='redfish', url=_url(addr, s.get('port')))
    elif kind == 'chassis_oneview':
        t.update(kind='oneview', url=_url(addr, s.get('port')), username=s.get('username'), password_env=secret)
        if s.get('domain'):
            t['domain'] = s['domain']
    return t


def cfg_from_control(base, ctrl, source_ids):
    """Cấu hình 1 lần chạy = phần netbox/state của config.yaml + cài đặt / nguồn lấy từ NetBox."""
    st = ctrl['settings']
    cfg = {**base}
    cfg['run'] = {**base['run'], 'dry_run': not st['allow_apply'], 'stale_after': st['stale_after'],
                  'exclude': st['exclude']}
    cfg['_exclude'] = [re.compile(p, re.I) for p in st['exclude']]
    cfg['defaults'] = {**base['defaults'], **st['defaults']}
    cfg['policy'] = {**C.POLICY_KEYS, **{k: v for k, v in st['policy'].items() if k in C.POLICY_KEYS}}
    srcs = {'vcenter': [], 'proxmox': [], 'redfish': {'defaults': {}, 'targets': []}, 'chassis': []}
    for s in ctrl['sources']:
        if source_ids and s['id'] not in source_ids:
            continue
        k = KIND_MAP.get(s['kind'])
        if not k:
            continue
        t = to_target(s)
        (srcs['redfish']['targets'] if k == 'redfish' else srcs[k]).append(t)
    cfg['sources'] = srcs
    return cfg


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []
        self.setFormatter(logging.Formatter('%(asctime)s %(levelname)-7s %(name)s: %(message)s', '%H:%M:%S'))

    def emit(self, record):
        if len(self.lines) < 20000:
            self.lines.append(self.format(record))


def execute(base_cfg, nb, job):
    """Chạy 1 lần theo yêu cầu từ NetBox; trả dict kết quả để POST về."""
    from .__main__ import SOURCES, _reconcile, _write_report, apply_exclude, collect_all
    run = job['run']
    mode = run['mode']
    ids = set(run.get('sources') or [])
    cfg = cfg_from_control(base_cfg, job, ids)
    ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    run_dir = os.path.join(cfg['run']['state_dir'], 'runs', f'{ts}-nb{run["id"]}')
    os.makedirs(run_dir, mode=0o700, exist_ok=True)
    cap = _ListHandler()
    fileh = logging.FileHandler(os.path.join(run_dir, 'run.log'), encoding='utf-8')
    fileh.setFormatter(cap.formatter)
    root = logging.getLogger()
    root.addHandler(cap)
    root.addHandler(fileh)
    result = {'status': 'done', 'counts': {}, 'source_results': {}, 'touched': 0, 'writes': 0, 'message': '',
              'changes': [], 'consumed': []}
    breaker = CircuitBreaker()
    nb.breaker = breaker
    writes0 = nb.writes
    dry = mode != 'apply'
    try:
        log.info('=== NetBox run #%s | %s | nguồn: %s ===', run['id'], {'apply': 'APPLY', 'test': 'TEST'}.get(
            mode, 'DRY-RUN (không ghi)'), ', '.join(sorted(str(i) for i in ids)) or 'tất cả nguồn đang bật')
        if mode == 'apply' and not job['settings']['allow_apply']:
            raise SafetyError('NetBox chưa cho phép ghi (Inventory settings)')
        results = result['source_results']
        try:
            data, ok_sources, failed = collect_all(cfg, breaker, list(SOURCES), None, results)
        except AuthError:
            result.update(status='aborted', message=f'Stopped: authentication error — {breaker.reason}'[:500])
            log.error('DỪNG TOÀN BỘ JOB (lỗi xác thực, không retry, chưa ghi gì vào NetBox): %s', breaker.reason)
            _write_report(run_dir, ts, dry, [], {}, {'AUTH': breaker.reason}, aborted=True)
            return result
        if failed:
            result['status'] = 'failed'
            result['message'] = f'{len(failed)} source(s) failed'
        if mode == 'test':
            log.info('TEST: chỉ thu thập, không đối chiếu / không ghi')
            _write_report(run_dir, ts, True, [], ok_sources, failed)
            return result
        excluded = apply_exclude(cfg, data)
        with store.lock(cfg):
            state = store.read(cfg, 'state.json', {})
            force = {(k, key) for k, key in job['decisions']['approved']}
            reject = {(k, key) for k, key in job['decisions']['rejected']}
            rc = Reconciler(nb, cfg, dry_run=dry, run_id=f'nb{run["id"]}', state=state, force=force, reject=reject)
            try:
                _reconcile(rc, data, cfg)
                if not ids:                       # stale chỉ khi chạy ĐỦ các nguồn
                    for src in sorted(ok_sources):
                        rc.mark_missing(src, int(cfg['run'].get('stale_after') or 3))
            except AuthError:
                result.update(status='aborted', message=f'NetBox refused a write: {breaker.reason}'[:500])
            if not dry:
                state['last_run'] = ts
                store.write(cfg, 'state.json', state)
        result['changes'] = [store.scrub(c) for c in rc.changes]
        result['counts'] = rc.counts()
        result['touched'] = rc.touched
        result['consumed'] = [[c['kind'], c['key']] for c in rc.changes
                              if c['status'] == 'applied' and (c['kind'], c['key']) in force]
        if result['counts'].get('failed') and result['status'] == 'done':
            result['status'] = 'failed'
            result['message'] = f"{result['counts']['failed']} write(s) failed"
        _write_report(run_dir, ts, dry, rc.changes, ok_sources, failed, aborted=result['status'] == 'aborted',
                      touched=rc.touched, excluded=excluded, writes=nb.writes - writes0)
        log.info('=== xong: %s | lần ghi NetBox: %d ===', ', '.join(f'{k}={v}' for k, v in
                                                            sorted(result['counts'].items())) or 'không có thay đổi',
                 nb.writes - writes0)
        return result
    except SafetyError as exc:
        result.update(status='aborted', message=f'Blocked: {exc}'[:500])
        log.error('DỪNG: %s', exc)
        return result
    except NetBoxError as exc:
        result.update(status='aborted', message=f'NetBox error: {exc}'[:500])
        log.error('NetBox lỗi: %s', exc)
        return result
    except SystemExit as exc:                        # store.lock: CLI đang chạy cùng lúc
        result.update(status='aborted', message=str(exc)[:500])
        return result
    except Exception as exc:                         # không để daemon chết vì 1 lần chạy lỗi
        log.exception('lỗi không mong đợi')
        result.update(status='aborted', message=f'{type(exc).__name__}: {exc}'[:500])
        return result
    finally:
        result['writes'] = nb.writes - writes0
        result['finished'] = datetime.now(timezone.utc).isoformat()
        try:
            with open(os.path.join(run_dir, 'report.md'), encoding='utf-8') as fh:
                result['report'] = fh.read()
        except OSError:
            result['report'] = ''
        result['log'] = '\n'.join(cap.lines)
        root.removeHandler(cap)
        root.removeHandler(fileh)
        fileh.close()


def daemon(base_cfg, make_nb, poll=30):
    """Vòng lặp chính. make_nb(breaker) -> client NetBox mới."""
    log.info('collector %s: chế độ daemon, hỏi NetBox mỗi %ss (%s)', __version__, poll, base_cfg['netbox']['url'])
    backoff = poll
    while True:
        breaker = CircuitBreaker()
        try:
            nb = make_nb(breaker)
            job = nb.call('POST', CLAIM, {'version': __version__})
            backoff = poll
            if job and job.get('run'):
                rid = job['run']['id']
                log.info('nhận lần chạy #%s (%s)', rid, job['run']['mode'])
                res = execute(base_cfg, nb, job)
                # gửi kết quả bằng client mới (cầu dao của lần chạy có thể đang mở do nguồn lỗi)
                make_nb(CircuitBreaker()).call('POST', RESULT.format(rid), res)
                log.info('đã gửi kết quả lần chạy #%s: %s', rid, res['status'])
                continue                              # còn việc thì làm tiếp ngay
        except AuthError:
            # token sync-bot sai / hết hạn / thiếu quyền: không dội NetBox, chờ lâu
            log.error('NetBox từ chối token của collector (sai / hết hạn / thiếu quyền control) -> chờ 5 phút')
            backoff = 300
        except (NetBoxError, OSError) as exc:
            log.warning('không gọi được NetBox: %s', exc)
            backoff = min(backoff * 2, 300)
        except C.ConfigError as exc:
            log.error('cấu hình: %s', exc)
            backoff = 300
        time.sleep(backoff)
