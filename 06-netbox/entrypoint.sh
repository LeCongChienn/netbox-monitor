#!/bin/sh
# Chạy các bước khởi tạo NetBox rồi mới chạy lệnh chính (CMD)
set -e

if [ "${SKIP_INIT:-false}" != "true" ]; then
    echo "==> Migrate database"
    python manage.py migrate --no-input

    echo "==> Gom file tĩnh (CSS/JS) cho nginx"
    python manage.py collectstatic --no-input

    echo "==> Dọn dẹp và đánh chỉ mục tìm kiếm"
    python manage.py remove_stale_contenttypes --no-input
    python manage.py reindex --lazy

    # Tạo tài khoản admin từ biến DJANGO_SUPERUSER_* (bỏ qua nếu đã có)
    if [ -n "${DJANGO_SUPERUSER_USERNAME}" ]; then
        echo "==> Tạo superuser ${DJANGO_SUPERUSER_USERNAME}"
        python manage.py createsuperuser --no-input >/dev/null 2>&1 \
            || echo "    (superuser đã tồn tại, bỏ qua)"
    fi
fi

echo "==> Chạy: $*"
exec "$@"
