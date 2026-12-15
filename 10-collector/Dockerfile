# Inventory collector chỉ đọc -> NetBox API. Chạy theo yêu cầu: docker compose run --rm collector <lệnh>
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt && rm /tmp/requirements.txt \
 && groupadd -g 1000 collector && useradd -u 1000 -g 1000 -M -d /nonexistent -s /usr/sbin/nologin collector \
 && mkdir -p /data /etc/collector && chown 1000:1000 /data && chmod 700 /data

# mã nguồn thuộc root, user collector chỉ đọc được
COPY collector /app/collector
RUN find /app -type d -exec chmod 755 {} + && find /app -type f -exec chmod 644 {} +

WORKDIR /app
USER 1000:1000
ENTRYPOINT ["python", "-m", "collector"]
CMD ["--help"]
