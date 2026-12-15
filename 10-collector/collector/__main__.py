"""CLI của inventory collector.

  python -m collector check-config                 kiểm tra config + secret + kết nối NetBox (không gọi nguồn)
  python -m collector run [--source S] [--target T] [--apply]
                                                   mặc định DRY-RUN; --apply mới ghi NetBox
  python -m collector pending                      thay đổi đang chờ duyệt
  python -m collector approve ID... | --all        duyệt -> áp dụng ở lần `run --apply` kế tiếp
  python -m collector reject ID... | --all         từ chối -> các lần sau bỏ qua (xem `decisions`)
  python -m collector decisions [--clear]          xem / xoá danh sách đã duyệt / từ chối
  python -m collector bootstrap                    tạo custom field, tag, cluster type, role, user sync-bot + token
  python -m collector devicetypes --library DIR --vendor Dell ...   nạp device type từ devicetype-library
"""
import argparse
import json
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import config as C
from . import store
from .netbox import NetBox, NetBoxError
from .reconcile import Reconciler
from .safety import AuthError, CircuitBreaker, SafetyError, SourceError

log = logging.getLogger('collector')
SOURCES = ('redfish', 'chassis', 'vcenter', 'proxmox')


def setup_logging(verbose, logfile=None):
    fmt = logging.Formatter('%(asctime)s %(levelname)-7s %(name)s: %(message)s', '%H:%M:%S')
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(fmt)
    root.addHandler(h)
    if logfile:
        fh = logging.FileHandler(logfile, encoding='utf-8')
        fh.setFormatter(fmt)
        root.addHandler(fh)
    for noisy in ('urllib3', 'requests'):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def netbox(cfg, breaker, token=None):
    nb = NetBox(cfg['netbox']['url'], token or C.netbox_token(cfg), breaker,
                verify=cfg['netbox'].get('verify_tls', True), timeout=cfg['netbox'].get('timeout', 30))
    return nb


# ==================================================================== thu thập (chỉ đọc nguồn)
def _targets(cfg, kind, only):
    src = cfg['sources'][kind]
    items = src['targets'] if kind == 'redfish' else (src or [])
    out = [t for t in items if t.get('enabled', True)]
    if only:
        out = [t for t in out if t['name'] in only or t.get('address') in only]
    return out


def _collector(kind):
    if kind == 'redfish':
        from .sources import redfish as m
    elif kind == 'chassis':
        from .sources import chassis as m
    elif kind == 'vcenter':
        from .sources import vcenter as m
    else:
        from .sources import proxmox as m
    return m.collect


def collect_all(cfg, breaker, kinds, only, results=None):
    """Trả về (data, ok_sources, failed). Lỗi xác thực ở bất kỳ đâu -> AuthError (cả job dừng, chưa ghi gì).
    results (tuỳ chọn): dict nhận kết quả từng nguồn {key: {name, status ok|failed|auth|skipped, message, counts}}."""
    data = {'servers': [], 'chassis': [], 'virt': []}
    ok_sources, failed = set(), {}
    results = results if results is not None else {}
    jobs = [(k, t) for k in kinds for t in _targets(cfg, k, only)]
    if not jobs:
        log.warning('không có nguồn nào được bật / khớp bộ lọc')
    for kind, t in jobs:
        results[str(t.get('_id') or f"{kind}:{t.get('name')}")] = {
            'name': t.get('name'), 'status': 'skipped', 'message': 'not reached (job stopped)', 'counts': {}}

    def one(job):
        kind, t = job
        name = f"{kind}:{t.get('name') or t.get('address')}"
        rkey = str(t.get('_id') or name)
        breaker.check()
        log.info('[%s] bắt đầu thu thập (chỉ đọc)', name)
        try:
            res = _collector(kind)(t, breaker, C.secret)
        except C.ConfigError as exc:
            failed[name] = f'config: {exc}'
            results[rkey].update(status='failed', message=f'config: {exc}'[:500])
            log.error('[%s] %s', name, exc)
            return
        except SourceError as exc:
            failed[name] = str(exc)
            results[rkey].update(status='failed', message=str(exc)[:500])
            log.error('[%s] lỗi nguồn (bỏ qua nguồn này, không đánh dấu stale): %s', name, exc)
            return
        except AuthError as exc:
            results[rkey].update(status='auth', message=(breaker.reason or str(exc))[:500])
            raise
        except SafetyError as exc:
            breaker.trip(f'SafetyError: {exc}')
            results[rkey].update(status='failed', message=f'blocked request: {exc}'[:500])
            raise
        if kind in ('redfish', 'chassis'):
            for x in res:
                x.update({k: t[k] for k in ('site', 'role', 'tenant') if t.get(k)})
            data['servers' if kind == 'redfish' else 'chassis'].extend(res)
            ok_sources.update(x['source'] for x in res)
            if kind == 'redfish':
                ok_sources.add(f"redfish:{t['address']}")
            else:
                ok_sources.add(f"chassis:{t['name']}")
            counts = {'servers' if kind == 'redfish' else 'chassis': len(res)}
            if kind == 'chassis':
                counts['blades'] = sum(len(x.get('bays') or []) for x in res)
        else:
            for c in res['clusters']:
                c.update({k: t[k] for k in ('site',) if t.get(k)})
            data['virt'].append(res)
            ok_sources.add(res['clusters'][0]['source'] if res['clusters'] else f"{kind}:{t['name']}")
            counts = {'clusters': len(res['clusters']), 'hosts': len(res['hosts']), 'vms': len(res['vms'])}
        results[rkey].update(status='ok', message='', counts=counts)
        log.info('[%s] xong: %s', name, ', '.join(f'{v} {k}' for k, v in counts.items()))

    bmc = [j for j in jobs if j[0] in ('redfish', 'chassis')]
    virt = [j for j in jobs if j[0] not in ('redfish', 'chassis')]
    # BMC: vài máy song song (mỗi BMC đúng 1 phiên, có giãn cách trong ReadOnlySession)
    with ThreadPoolExecutor(max_workers=max(1, int(cfg['run'].get('max_workers') or 1))) as ex:
        for f in [ex.submit(one, j) for j in bmc]:
            f.result()
    for j in virt:                       # vCenter / Proxmox: tuần tự, 1 phiên mỗi nguồn
        one(j)
    breaker.check()
    return data, ok_sources, failed


def apply_exclude(cfg, data):
    n = 0
    keep = []
    for s in data['servers']:
        if C.excluded(cfg, s.get('name'), s.get('serial'), s.get('bmc_address')):
            n += 1
            continue
        keep.append(s)
    data['servers'] = keep
    data['chassis'] = [c for c in data['chassis'] if not C.excluded(cfg, c.get('name'), c.get('serial'))]
    for v in data['virt']:
        before = len(v['vms']) + len(v['hosts'])
        v['hosts'] = [h for h in v['hosts'] if not C.excluded(cfg, h['name'], h.get('serial'))]
        v['vms'] = [m for m in v['vms'] if not C.excluded(
            cfg, m['name'], m['uuid'], *[ip for nic in m.get('nics') or [] for ip in nic.get('ips') or []])]
        n += before - len(v['vms']) - len(v['hosts'])
    if n:
        log.info('exclude: bỏ %d đối tượng theo run.exclude', n)
    return n


# ==================================================================== run
def cmd_run(cfg, args):
    ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    run_dir = os.path.join(cfg['run']['state_dir'], 'runs', ts)
    os.makedirs(run_dir, mode=0o700, exist_ok=True)
    setup_logging(args.verbose, os.path.join(run_dir, 'run.log'))
    dry = not args.apply
    if args.apply and cfg['run'].get('dry_run') and not args.force_apply:
        # run.dry_run: true trong config = khoá an toàn; phải đổi config HOẶC thêm --force-apply
        log.error('config run.dry_run=true -> từ chối ghi. Đổi run.dry_run: false hoặc thêm --force-apply')
        return 2
    kinds = [args.source] if args.source else list(SOURCES)
    log.info('=== run %s | %s | nguồn: %s ===', ts, 'DRY-RUN (không ghi)' if dry else 'APPLY', ', '.join(kinds))
    breaker = CircuitBreaker()
    nb = netbox(cfg, breaker)
    try:
        st = nb.status()
        log.info('NetBox %s OK', st.get('netbox-version'))
        data, ok_sources, failed = collect_all(cfg, breaker, kinds, set(args.target or []))
    except AuthError as exc:
        log.error('DỪNG TOÀN BỘ JOB (lỗi xác thực, không retry, chưa ghi gì vào NetBox): %s', breaker.reason or exc)
        _write_report(run_dir, ts, dry, [], {}, {'AUTH': breaker.reason or str(exc)}, aborted=True)
        return 3
    except SafetyError as exc:
        log.error('DỪNG: request bị chặn: %s', exc)
        return 4
    except NetBoxError as exc:
        log.error('NetBox không truy cập được: %s', exc)
        return 5
    excluded = apply_exclude(cfg, data)

    with store.lock(cfg):
        state = store.read(cfg, 'state.json', {})
        dec = store.read(cfg, 'decisions.json', {'approved': {}, 'rejected': {}})
        force = {tuple(k.split('|', 1)) for k in dec['approved']}
        reject = {tuple(k.split('|', 1)) for k in dec['rejected']}
        rc = Reconciler(nb, cfg, dry_run=dry, run_id=ts, state=state, force=force, reject=reject)
        aborted = False
        try:
            _reconcile(rc, data, cfg)
            if not args.target:              # chỉ đánh dấu stale khi đã quét ĐỦ nguồn đó
                for src in sorted(ok_sources):
                    rc.mark_missing(src, int(cfg['run'].get('stale_after') or 3))
        except AuthError as exc:
            aborted = True
            log.error('DỪNG: NetBox từ chối quyền: %s', breaker.reason or exc)
        if not dry:
            state['last_run'] = ts
            store.write(cfg, 'state.json', state)
            used = {f"{c['kind']}|{c['key']}" for c in rc.changes if c['status'] == 'applied'}
            dec['approved'] = {k: v for k, v in dec['approved'].items() if k not in used}
            store.write(cfg, 'decisions.json', dec)
        pending = [store.scrub(c) for c in rc.changes if c['status'] == 'pending']
        store.write(cfg, 'pending.json', {'run': ts, 'dry_run': dry, 'changes': pending})
    _write_report(run_dir, ts, dry, rc.changes, ok_sources, failed, aborted=aborted, touched=rc.touched,
                  excluded=excluded, writes=nb.writes)
    cnt = rc.counts()
    log.info('=== xong: %s | chỉ cập nhật last_seen: %d | lần ghi NetBox: %d | nguồn lỗi: %d | báo cáo: %s ===',
             ', '.join(f'{k}={v}' for k, v in sorted(cnt.items())) or 'không có thay đổi', rc.touched, nb.writes,
             len(failed), os.path.join(run_dir, 'report.md'))
    if dry:
        log.info('DRY-RUN: chưa ghi gì. Xem report rồi chạy lại với --apply')
    if cnt.get('pending'):
        log.info('%d thay đổi chờ duyệt: python -m collector pending', cnt['pending'])
    return 1 if (failed or aborted or cnt.get('failed')) else 0


def _reconcile(rc, data, cfg):
    for s in data['servers']:                                         # Manufacturer/Type -> Device -> ...
        rc.sync_server(s)
    for c in data['chassis']:
        rc.sync_chassis(c)
    for v in data['virt']:                                             # Cluster -> host -> VM -> ...
        ctype = v['clusters'][0]['type'] if v['clusters'] else None
        for c in v['clusters']:
            rc.sync_cluster(c)
        for h in v['hosts']:
            rc.sync_host(h, ctype)
        for m in v['vms']:
            rc.sync_vm(m, ctype)


def _write_report(run_dir, ts, dry, changes, ok_sources, failed, aborted=False, touched=0, excluded=0, writes=0):
    with open(os.path.join(run_dir, 'changes.json'), 'w', encoding='utf-8') as fh:
        json.dump([store.scrub(c) for c in changes], fh, ensure_ascii=False, indent=1, default=str)
    lines = [f'# Inventory collector — {ts}', '',
             f'- Chế độ: **{"DRY-RUN (không ghi)" if dry else "APPLY"}**' + (' — **ĐÃ DỪNG GIỮA CHỪNG**' if aborted else ''),
             f'- Nguồn thành công: {", ".join(sorted(ok_sources)) or "—"}',
             f'- Nguồn lỗi: {", ".join(f"{k} ({v})" for k, v in failed.items()) or "—"}',
             f'- Chỉ cập nhật last_seen: {touched} · loại trừ: {excluded} · lần ghi NetBox: {writes}', '']
    order = ['failed', 'pending', 'applied', 'planned', 'info', 'rejected', 'skipped']
    titles = {'failed': 'Lỗi khi ghi', 'pending': 'Chờ duyệt (collector approve ID)', 'applied': 'Đã áp dụng',
              'planned': 'Sẽ áp dụng (dry-run)', 'info': 'Cần người kiểm tra (không tự sửa)',
              'rejected': 'Đã từ chối trước đó', 'skipped': 'Bỏ qua theo policy (off)'}
    for st in order:
        rows = [c for c in changes if c['status'] == st]
        if not rows:
            continue
        lines += [f'## {titles[st]} ({len(rows)})', '', '| ID | Loại | Nội dung |', '|---|---|---|']
        lines += [f"| {c['id']} | {c['kind']} | {c['summary'].replace('|', '/')}"
                  + (f" — {c.get('error', '')[:200]}" if st == 'failed' else '') + ' |' for c in rows]
        lines.append('')
    with open(os.path.join(run_dir, 'report.md'), 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines))


# ==================================================================== duyệt
def cmd_pending(cfg, args):
    p = store.read(cfg, 'pending.json', {})
    rows = p.get('changes') or []
    if not rows:
        print('Không có thay đổi chờ duyệt.')
        return 0
    print(f"Chờ duyệt từ lần chạy {p.get('run')} ({'dry-run' if p.get('dry_run') else 'apply'}):")
    for c in rows:
        print(f"  {c['id']}  [{c['kind']}] {c['summary']}")
    print('\nDuyệt: python -m collector approve <ID>... | --all   Từ chối: python -m collector reject <ID>...')
    return 0


def cmd_decide(cfg, args, which):
    p = store.read(cfg, 'pending.json', {})
    rows = p.get('changes') or []
    pick = rows if args.all else [c for c in rows if c['id'] in set(args.ids)]
    missing = set(args.ids or []) - {c['id'] for c in rows}
    if missing:
        print(f'Không thấy ID: {", ".join(sorted(missing))} (xem `pending`)')
    if not pick:
        return 1
    with store.lock(cfg):
        dec = store.read(cfg, 'decisions.json', {'approved': {}, 'rejected': {}})
        now = datetime.now(timezone.utc).isoformat(timespec='seconds')
        other = 'rejected' if which == 'approved' else 'approved'
        for c in pick:
            k = f"{c['kind']}|{c['key']}"
            dec[which][k] = {'at': now, 'summary': c['summary'], 'by': os.environ.get('USER') or 'cli'}
            dec[other].pop(k, None)
        store.write(cfg, 'decisions.json', dec)
    verb = 'Đã duyệt' if which == 'approved' else 'Đã từ chối'
    for c in pick:
        print(f"{verb}: {c['id']} [{c['kind']}] {c['summary']}")
    if which == 'approved':
        print('\nÁp dụng: python -m collector run --apply (thay đổi đã duyệt sẽ được ghi ở lần chạy đó)')
    return 0


def cmd_decisions(cfg, args):
    with store.lock(cfg):
        dec = store.read(cfg, 'decisions.json', {'approved': {}, 'rejected': {}})
        if args.clear:
            store.write(cfg, 'decisions.json', {'approved': {}, 'rejected': {}})
            print('Đã xoá danh sách duyệt / từ chối.')
            return 0
    for which in ('approved', 'rejected'):
        print(f'{which}:')
        for k, v in dec[which].items():
            print(f"  {k}  {v.get('at')}  {v.get('summary')}")
    return 0


# ==================================================================== check-config
def cmd_check(cfg, args):
    setup_logging(args.verbose)
    ok = True
    breaker = CircuitBreaker()
    try:
        nb = netbox(cfg, breaker)
        st = nb.status()
        print(f"[OK] NetBox {cfg['netbox']['url']} (v{st.get('netbox-version')})")
        for ep, slug in (('extras/custom-fields/', None), ('extras/tags/', 'auto-sync'), ('extras/tags/', 'needs-review'),
                         ('extras/tags/', 'stale')):
            if slug and not nb.first(ep, slug=slug):
                print(f'[FAIL] thiếu tag {slug} -> chạy bootstrap')
                ok = False
        for name in ('last_seen', 'sync_source', 'uplink_switch', 'uplink_port'):
            if not nb.first('extras/custom-fields/', name=name):
                print(f'[FAIL] thiếu custom field {name} -> chạy bootstrap')
                ok = False
        for slug in {cfg['defaults']['server_role'], cfg['defaults']['chassis_role']}:
            if not nb.first('dcim/device-roles/', slug=slug):
                print(f'[WARN] chưa có device role {slug}')
        if cfg['defaults'].get('site') and not nb.first('dcim/sites/', slug=cfg['defaults']['site']):
            print(f"[FAIL] defaults.site '{cfg['defaults']['site']}' không có trong NetBox")
            ok = False
    except (C.ConfigError, NetBoxError, AuthError) as exc:
        print(f'[FAIL] NetBox: {exc}')
        ok = False
    for kind in SOURCES:
        for t in _targets(cfg, kind, None):
            keys = ['username', 'password'] if kind in ('redfish', 'chassis', 'vcenter') else ['token_secret']
            if kind == 'proxmox' and not t.get('token_id'):
                keys.append('token_id')
            for k in keys:
                if k == 'username' and t.get('username'):
                    continue
                try:
                    C.secret(t, k)
                except C.ConfigError as exc:
                    print(f'[FAIL] {kind}:{t["name"]}: {exc}')
                    ok = False
            print(f"[OK] {kind}:{t['name']} cấu hình hợp lệ (chưa kết nối — dùng run để thử)")
    print(f"Policy: {', '.join(f'{k}={v}' for k, v in cfg['policy'].items())}")
    print(f"Dry-run khoá trong config: {cfg['run'].get('dry_run')}  stale sau {cfg['run'].get('stale_after')} lần")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog='collector', description='Inventory collector chỉ đọc -> NetBox')
    ap.add_argument('-c', '--config', default=os.environ.get('COLLECTOR_CONFIG', '/etc/collector/config.yaml'))
    ap.add_argument('-v', '--verbose', action='store_true')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('check-config')
    dm = sub.add_parser('daemon', help='nhận lệnh từ giao diện NetBox (Monitor -> Inventory sync)')
    dm.add_argument('--poll', type=int, default=int(os.environ.get('COLLECTOR_POLL', '30')))
    r = sub.add_parser('run')
    r.add_argument('--source', choices=SOURCES)
    r.add_argument('--target', action='append', help='tên / địa chỉ nguồn (lặp lại được)')
    r.add_argument('--apply', action='store_true', help='ghi vào NetBox (mặc định chỉ dry-run)')
    r.add_argument('--force-apply', action='store_true', help='bỏ qua khoá run.dry_run trong config')
    sub.add_parser('pending')
    for name in ('approve', 'reject'):
        p = sub.add_parser(name)
        p.add_argument('ids', nargs='*')
        p.add_argument('--all', action='store_true')
    d = sub.add_parser('decisions')
    d.add_argument('--clear', action='store_true')
    b = sub.add_parser('bootstrap', help='cần NETBOX_ADMIN_TOKEN (chỉ dùng 1 lần)')
    b.add_argument('--allowed-ips', default='', help='giới hạn IP dùng token sync-bot, vd 10.0.0.5/32')
    b.add_argument('--token-out', default='/data/sync-bot.token', help='file 600 nhận token (không in ra màn hình)')
    b.add_argument('--no-token', action='store_true')
    b.add_argument('--expires-days', type=int, default=365, help='token hết hạn sau N ngày (xoay vòng định kỳ)')
    t = sub.add_parser('devicetypes', help='nạp device type từ devicetype-library (cần NETBOX_ADMIN_TOKEN)')
    t.add_argument('--library', required=True, help='thư mục devicetype-library (có device-types/)')
    t.add_argument('--vendor', action='append', required=True, help='Dell, HPE, Lenovo... (tên thư mục)')
    t.add_argument('--match', default='', help='regex lọc model, vd "PowerEdge R[67]|ProLiant DL3"')
    t.add_argument('--apply', action='store_true')
    args = ap.parse_args(argv)
    try:
        cfg = C.load(args.config)
    except (OSError, C.ConfigError) as exc:
        print(f'Lỗi config {args.config}: {exc}', file=sys.stderr)
        return 2
    if args.cmd == 'daemon':
        setup_logging(args.verbose)
        from .remote import daemon
        return daemon(cfg, lambda br: netbox(cfg, br), poll=max(10, args.poll))
    if args.cmd == 'run':
        return cmd_run(cfg, args)
    if args.cmd == 'check-config':
        return cmd_check(cfg, args)
    if args.cmd == 'pending':
        return cmd_pending(cfg, args)
    if args.cmd in ('approve', 'reject'):
        if not args.ids and not args.all:
            print('Cần ID hoặc --all')
            return 2
        return cmd_decide(cfg, args, 'approved' if args.cmd == 'approve' else 'rejected')
    if args.cmd == 'decisions':
        return cmd_decisions(cfg, args)
    setup_logging(args.verbose)
    from . import admin
    if args.cmd == 'bootstrap':
        return admin.bootstrap(cfg, args)
    return admin.devicetypes(cfg, args)


if __name__ == '__main__':
    sys.exit(main())
