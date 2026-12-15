"""Trạng thái bền vững trong /data (volume riêng của collector, không nằm trong NetBox).

/data/state.json      đếm số lần liên tiếp không thấy đối tượng (để gắn stale)
/data/pending.json    thay đổi chờ duyệt của lần chạy gần nhất (mỗi nguồn)
/data/decisions.json  duyệt / từ chối: {"approved": {"kind|key": ts}, "rejected": {...}}
/data/runs/<ts>/      changes.json, report.md, run.log của từng lần chạy
"""
import fcntl
import json
import os
from contextlib import contextmanager

SECRET_KEYS = ('password', 'secret', 'token')


def _path(cfg, name):
    return os.path.join(cfg['run']['state_dir'], name)


def read(cfg, name, default):
    try:
        with open(_path(cfg, name), encoding='utf-8') as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


def write(cfg, name, data):
    path = _path(cfg, name)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1, default=str)
    os.replace(tmp, path)


@contextmanager
def lock(cfg):
    """Không cho 2 lần chạy cùng lúc (tránh gấp đôi tải lên vCenter/BMC)."""
    os.makedirs(cfg['run']['state_dir'], mode=0o700, exist_ok=True)
    fd = os.open(_path(cfg, '.lock'), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit('collector đang chạy ở tiến trình khác (/data/.lock) -> thoát') from None
        yield
    finally:
        os.close(fd)


def scrub(obj):
    """Bỏ khối 'target' (cấu hình nguồn) và mọi khoá giống secret khỏi payload trước khi ghi file."""
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items()
                if k != 'target' and not any(s in k.lower() for s in SECRET_KEYS)}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    return obj
