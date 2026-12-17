# Cấu hình gunicorn cho NetBox (bind mount :ro vào /opt/netbox/gunicorn.conf.py, xem docker-compose.yml)
# Máy lab nhỏ (2 CPU, ~3 GB RAM): nạp NetBox MỘT lần ở tiến trình chính rồi fork -> các worker dùng chung bộ nhớ
# (copy-on-write) thay vì mỗi worker tự nạp ~370 MB; worker mới (sau max_requests / bị kill) sẵn sàng ngay,
# không phải nạp lại URL + GraphQL schema (~8 s trên máy này).
bind = "0.0.0.0:8080"
workers = 2                 # = số CPU; nhiều worker hơn chỉ tốn RAM
threads = 4                 # vẫn phục vụ được 8 request đồng thời
timeout = 120
preload_app = True          # netbox/wsgi.py đã tự nạp url_patterns khi import -> làm nóng sẵn ở master
max_requests = 1000         # làm mới worker định kỳ, chống phình bộ nhớ
max_requests_jitter = 100   # các worker không làm mới cùng lúc
accesslog = "-"
control_socket = "/opt/netbox/.gunicorn/gunicorn.ctl"


def when_ready(server):
    # Kết nối DB / cache mở lúc nạp ở master không được dùng chung cho các worker sau khi fork
    from django.core.cache import caches
    from django.db import connections
    connections.close_all()
    caches.close_all()
