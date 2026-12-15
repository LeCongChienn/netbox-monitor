# syntax=docker/dockerfile:1
# ^ Dòng đặc biệt: dùng cú pháp Dockerfile mới nhất của BuildKit (buildx)

# ==========================================================
#  Biến dùng chung cho cả 2 stage (khai báo trước FROM đầu tiên)
# ==========================================================
ARG PYTHON_VERSION=3.12

# ==========================================================
#  STAGE 1 - builder: tải code + cài thư viện Python
#  (stage này có trình biên dịch, nặng, sẽ bị bỏ đi sau khi build)
# ==========================================================
FROM python:${PYTHON_VERSION}-slim AS builder

# Phiên bản NetBox, đổi lúc build bằng: --build-arg NETBOX_VERSION=v4.x.y
ARG NETBOX_VERSION=v4.7.5

# Gói hệ thống cần để biên dịch thư viện Python của NetBox
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git build-essential libpq-dev libxml2-dev libxslt1-dev \
        libffi-dev libssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Tải source NetBox đúng phiên bản, bỏ thư mục .git cho nhẹ
RUN git clone --depth 1 -b ${NETBOX_VERSION} \
        https://github.com/netbox-community/netbox.git /opt/netbox \
    && rm -rf /opt/netbox/.git

# Tạo virtualenv và cài toàn bộ thư viện Python (đã gồm gunicorn)
RUN python -m venv /opt/netbox/venv \
    && /opt/netbox/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/netbox/venv/bin/pip install --no-cache-dir -r /opt/netbox/requirements.txt

# Build tài liệu offline (nút Help trong giao diện) vào netbox/project-static/docs
WORKDIR /opt/netbox
RUN /opt/netbox/venv/bin/zensical build

# Thư viện cài thêm cho custom script (vd. pysnmp cho HealthCheck).
# Đặt sau cùng để sửa file này không làm build lại các bước nặng phía trên.
COPY local_requirements.txt /opt/netbox/local_requirements.txt
RUN /opt/netbox/venv/bin/pip install --no-cache-dir -r /opt/netbox/local_requirements.txt

# ==========================================================
#  STAGE 2 - runtime: image cuối cùng, chỉ chứa thứ cần để CHẠY
# ==========================================================
FROM python:${PYTHON_VERSION}-slim

LABEL org.opencontainers.image.title="my-netbox" \
      org.opencontainers.image.description="NetBox tự build từ source"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/netbox/venv/bin:${PATH}" \
    PYTHONPATH="/opt/netbox/plugins"
# ^ PYTHONPATH: plugin nội bộ (./plugins) được bind mount vào đây, xem docker-compose.yml

# Chỉ cần thư viện client PostgreSQL lúc chạy (không cần trình biên dịch)
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Tạo user thường để không chạy bằng root
RUN useradd --system --home-dir /opt/netbox --shell /usr/sbin/nologin netbox

# Lấy kết quả từ stage builder sang (code + venv).
# Bảo mật: code thuộc root, user netbox chỉ đọc -> process NetBox (hoặc custom script) không sửa được mã nguồn
COPY --from=builder /opt/netbox /opt/netbox

# File cấu hình NetBox (đọc giá trị từ biến môi trường), cũng thuộc root, chỉ đọc
COPY --chmod=644 configuration.py /opt/netbox/netbox/netbox/configuration.py

# Script khởi động; sed để bỏ ký tự CRLF nếu file bị sửa trên Windows
COPY --chmod=755 entrypoint.sh /usr/local/bin/entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && mkdir -p /opt/netbox/netbox/static /opt/netbox/netbox/media \
    && chown -R netbox:netbox /opt/netbox/netbox/static /opt/netbox/netbox/media

WORKDIR /opt/netbox/netbox
USER netbox

# Gunicorn lắng nghe cổng 8080 bên trong container
EXPOSE 8080

# Docker tự kiểm tra NetBox còn sống không (gọi trang /login/)
# start-period dài vì lần chạy đầu phải migrate vài trăm bước (3-5 phút)
HEALTHCHECK --interval=15s --timeout=5s --start-period=600s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/login/', timeout=4)" || exit 1

ENTRYPOINT ["entrypoint.sh"]
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "3", "--threads", "3", \
     "--timeout", "120", "--access-logfile", "-", "netbox.wsgi"]
