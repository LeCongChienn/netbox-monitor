# Màu Device role không trùng nhau: role mới (do Scan, Network map hay người dùng tạo trên giao diện)
# mà chọn màu đã có role khác dùng -> tự đổi sang màu còn trống khác xa nhất để phân biệt được trên danh sách / bản đồ.
# Chỉ áp khi TẠO role; sửa role có sẵn thì giữ nguyên màu người dùng chọn.
from django.db.models.signals import pre_save
from django.dispatch import receiver

from dcim.models import DeviceRole

# Bảng màu dễ phân biệt
PALETTE = [
    'f44336', '2196f3', '4caf50', 'ff9800', '9c27b0', '00bcd4', '795548', '3f51b5', 'e91e63', '8bc34a',
    'ffc107', '009688', '607d8b', '673ab7', 'cddc39', '03a9f4', 'ff5722', '9e9e9e', 'aa1409', '1b5e20',
    '0d47a1', 'f57f17', '4a148c', '006064', '3e2723', '880e4f', '33691e', '263238', 'b71c1c', '01579b',
]


def _rgb(c):
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))


def _dist(a, b):
    return sum((x - y) ** 2 for x, y in zip(_rgb(a), _rgb(b)))


def used_colors(exclude_pk=None):
    qs = DeviceRole.objects.all()
    if exclude_pk:
        qs = qs.exclude(pk=exclude_pk)
    return {(c or '').lower() for c in qs.values_list('color', flat=True)}


def free_color(preferred, exclude_pk=None):
    """Màu mong muốn nếu chưa role nào dùng; không thì màu trống trong PALETTE KHÁC XA NHẤT so với
    mọi màu đã dùng (tránh ra hai sắc gần giống nhau như xanh lam / xanh lam nhạt)."""
    preferred = (preferred or '9e9e9e').lower()
    used = used_colors(exclude_pk)
    if preferred not in used:
        return preferred
    free = [c for c in PALETTE if c not in used]
    if free:
        if not used:
            return free[0]
        return max(free, key=lambda c: min(_dist(c, u) for u in used if len(u) == 6))
    # Hết bảng màu: sinh màu mới bằng cách xoay giá trị cho tới khi không trùng
    n = int(preferred, 16)
    for step in range(1, 4096):
        c = f'{(n + step * 0x3b5f1d) % 0xffffff:06x}'
        if c not in used:
            return c
    return preferred


@receiver(pre_save, sender=DeviceRole)
def _unique_role_color(sender, instance, raw=False, **kwargs):
    if raw or instance.pk:          # loaddata hoặc sửa role có sẵn -> không đụng
        return
    instance.color = free_color(instance.color)
