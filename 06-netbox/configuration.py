# Cấu hình NetBox - mọi giá trị đọc từ biến môi trường (file .env)
import os


def env(name, default=None):
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"Thiếu biến môi trường bắt buộc: {name}")
    return value


# ---------- Bắt buộc ----------
# Liệt kê tên/IP cụ thể (cách nhau bởi dấu cách); không cho dùng "*" (chống giả mạo Host header)
ALLOWED_HOSTS = env("ALLOWED_HOSTS").split()
if "*" in ALLOWED_HOSTS:
    raise RuntimeError("ALLOWED_HOSTS không được chứa '*': liệt kê tên miền/IP cụ thể trong .env")

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("DB_NAME", "netbox"),
        "USER": env("DB_USER", "netbox"),
        "PASSWORD": env("DB_PASSWORD"),
        "HOST": env("DB_HOST", "postgres"),
        "PORT": env("DB_PORT", ""),
        "CONN_MAX_AGE": 300,
    }
}

REDIS = {
    "tasks": {
        "HOST": env("REDIS_HOST", "redis"),
        "PORT": int(env("REDIS_PORT", "6379")),
        "USERNAME": "",
        "PASSWORD": env("REDIS_PASSWORD", ""),
        "DATABASE": 0,
        "SSL": False,
    },
    "caching": {
        "HOST": env("REDIS_HOST", "redis"),
        "PORT": int(env("REDIS_PORT", "6379")),
        "USERNAME": "",
        "PASSWORD": env("REDIS_PASSWORD", ""),
        "DATABASE": 1,
        "SSL": False,
    },
}

SECRET_KEY = env("SECRET_KEY")

# Cần cho API token v2 (NetBox 4.5+), mỗi pepper >= 50 ký tự
API_TOKEN_PEPPERS = {1: env("API_TOKEN_PEPPER")}

# ---------- Bảo mật đăng nhập ----------
# (LOGIN_REQUIRED: NetBox 4.7 luôn bắt đăng nhập, tham số đã deprecated nên không đặt nữa)
LOGIN_TIMEOUT = int(env("LOGIN_TIMEOUT", str(8 * 3600)))  # phiên tự hết hạn sau 8 giờ
LOGIN_PERSISTENCE = False                                 # không tự gia hạn phiên khi đang dùng
EXEMPT_VIEW_PERMISSIONS = []                              # không cho xem gì khi chưa có quyền
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
]

# ---------- Tùy chọn ----------
TIME_ZONE = env("TIME_ZONE", "UTC")
CSRF_TRUSTED_ORIGINS = env("CSRF_TRUSTED_ORIGINS", "").split()

# Custom script (vd. scripts/health_check.py) - mount từ ./scripts, không dùng /opt/netbox/scripts
# vì thư mục đó chứa script công cụ của mã nguồn NetBox
SCRIPTS_ROOT = env("SCRIPTS_ROOT", "/opt/netbox/custom-scripts")

# Plugin nội bộ (mount từ ./plugins vào /opt/netbox/plugins, có trong PYTHONPATH - xem Dockerfile)
# netbox_monitor: menu "Monitor" + trang tổng quan /plugins/monitor/
PLUGINS = ["netbox_monitor"]

# ---------- Email (script HealthCheck gửi cảnh báo cho contact On-call) ----------
# Gmail: bật xác minh 2 bước rồi tạo App Password (16 ký tự) cho EMAIL_PASSWORD
EMAIL = {
    "SERVER": env("EMAIL_SERVER", "localhost"),
    "PORT": int(env("EMAIL_PORT", "25")),
    "USERNAME": env("EMAIL_USERNAME", ""),
    "PASSWORD": env("EMAIL_PASSWORD", ""),
    "USE_SSL": env("EMAIL_USE_SSL", "false").lower() == "true",
    "USE_TLS": env("EMAIL_USE_TLS", "false").lower() == "true",
    "TIMEOUT": int(env("EMAIL_TIMEOUT", "10")),
    "FROM_EMAIL": env("EMAIL_FROM", ""),
}
