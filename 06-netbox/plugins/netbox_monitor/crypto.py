"""Mã hoá secret lưu trong DB (mật khẩu / private key của SSH credential).

Khoá lấy từ biến môi trường MON_CRED_KEY (Fernet key, base64 32 byte, nằm trong .env, KHÔNG nằm trong DB),
không có thì suy ra từ SECRET_KEY của NetBox. Lộ DB / file backup DB mà không có .env thì không giải mã được.
Giá trị đã mã hoá có tiền tố "enc1:"; chuỗi rỗng giữ nguyên là rỗng.
"""
import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings

PREFIX = 'enc1:'


def _fernet():
    key = os.environ.get('MON_CRED_KEY', '').strip()
    if not key:
        digest = hashlib.sha256(b'netbox_monitor:' + settings.SECRET_KEY.encode()).digest()
        key = base64.urlsafe_b64encode(digest).decode()
    return Fernet(key.encode())


def encrypt(value):
    if not value:
        return ''
    if value.startswith(PREFIX):
        return value
    return PREFIX + _fernet().encrypt(value.encode()).decode()


def decrypt(value):
    """Trả về chuỗi gốc; sai khoá (đổi MON_CRED_KEY) -> ValueError, không bao giờ trả về chuỗi mã hoá."""
    if not value:
        return ''
    if not value.startswith(PREFIX):
        return value
    try:
        return _fernet().decrypt(value[len(PREFIX):].encode()).decode()
    except InvalidToken as exc:
        raise ValueError('Cannot decrypt credential: MON_CRED_KEY changed or missing') from exc
