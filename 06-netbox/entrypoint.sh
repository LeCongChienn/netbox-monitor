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

    # Không tạo sẵn tài khoản admin: lần đầu mở web sẽ vào trang khởi tạo (plugin netbox_monitor/firstrun.py)
fi

echo "==> Chạy: $*"
exec "$@"
