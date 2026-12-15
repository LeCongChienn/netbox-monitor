#!/usr/bin/env bash
# Backup hằng ngày NetBox: PostgreSQL (pg_dump, gzip) + thư mục media -> 06-netbox/backups/ (700, file 600).
# Giữ KEEP_DAYS ngày (mặc định 14). Không in / truyền mật khẩu: pg_dump chạy trong container postgres
# bằng biến POSTGRES_USER / POSTGRES_DB của chính container (kết nối local socket, trust).
# Cron (user Admin):  15 2 * * *  bash /home/Admin/docker-lab/06-netbox/backup.sh >> $HOME/netbox-backup.log 2>&1
# Khôi phục DB:  gunzip -c backups/netbox-<ts>.sql.gz | docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" "$POSTGRES_DB"'
set -euo pipefail
umask 077
cd "$(dirname "$0")"
KEEP_DAYS=${KEEP_DAYS:-14}
TS=$(date +%Y%m%d-%H%M%S)
mkdir -p backups && chmod 700 backups

db="backups/netbox-$TS.sql.gz"
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" --no-owner "$POSTGRES_DB"' | gzip -9 > "$db.part"
# dump hỏng / rỗng -> không thay bản cũ
if [ "$(gzip -cd "$db.part" | head -c 200000 | grep -c 'PostgreSQL database dump')" -lt 1 ]; then
    rm -f "$db.part"; echo "$(date -Is) [FAIL] pg_dump không hợp lệ"; exit 1
fi
mv "$db.part" "$db"

media="backups/netbox-media-$TS.tgz"
docker compose exec -T netbox tar czf - -C /opt/netbox/netbox/media . > "$media.part" && mv "$media.part" "$media"

chmod 600 backups/*
find backups -maxdepth 1 -type f \( -name 'netbox-2*.sql.gz' -o -name 'netbox-media-2*.tgz' \) -mtime +"$KEEP_DAYS" -delete
echo "$(date -Is) [OK] $db ($(du -h "$db" | cut -f1)), $media; giữ $KEEP_DAYS ngày"
