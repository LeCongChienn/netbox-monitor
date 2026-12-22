#!/usr/bin/env bash
# =====================================================================================
# install.sh — cài lab NetBox đã tuỳ biến (plugin Monitor, script, collector...) lên máy mới
#
#   git clone <repo> docker-lab && cd docker-lab
#   bash install.sh                 # chỉ NetBox
#   bash install.sh --all           # NetBox + inventory collector (+ Zabbix / DNS / proxy nếu có thư mục)
#
# Tuỳ chọn:
#   --ip <địa chỉ>   IP của máy này (mặc định: tự dò). Thay IP cũ 172.30.61.10 trong cấu hình DNS/proxy.
#   --host <tên>     tên DNS người dùng mở NetBox (mặc định: hostname -f), ghi vào ALLOWED_HOSTS
#   --all            cài thêm 10-collector; 07-zabbix, 08-dns-dhcp, 09-proxy không có trong repo -> chỉ cài nếu có thư mục
#   --with-cron      thêm cron backup NetBox hằng ngày 02:15
#   --no-start       chỉ tạo .env / khoá / quyền file, không build / chạy container
#
# An toàn khi chạy lại: .env, khoá SSH, token đã có thì GIỮ NGUYÊN (không sinh lại secret).
# Không cần dữ liệu cũ: NetBox mới tạo DB trống, plugin tự tạo cấu hình mặc định (migration 0010_bootstrap...).
# =====================================================================================
set -euo pipefail

OLD_IP=172.30.61.10
IP="" ; HOST="" ; ALL=0 ; CRON=0 ; NOSTART=0
while [ $# -gt 0 ]; do
    case "$1" in
        --ip) IP="${2:?thiếu giá trị cho --ip}"; shift 2 ;;
        --host) HOST="${2:?thiếu giá trị cho --host}"; shift 2 ;;
        --all) ALL=1; shift ;;
        --with-cron) CRON=1; shift ;;
        --no-start) NOSTART=1; shift ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "Tham số lạ: $1 (xem --help)"; exit 2 ;;
    esac
done

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$ROOT"

say()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
info() { printf '    %s\n' "$*"; }
die()  { printf '\033[1;31m[LỖI] %s\033[0m\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- 0. kiểm tra máy
say "Kiểm tra máy"
for c in docker openssl ssh-keygen sed awk; do command -v "$c" >/dev/null || die "thiếu lệnh: $c"; done
docker compose version >/dev/null 2>&1 || die "thiếu Docker Compose v2 (docker compose ...)"
[ "$NOSTART" = 1 ] || docker info >/dev/null 2>&1 || die "không gọi được Docker (thêm user vào nhóm docker rồi đăng nhập lại)"
if [ "$(id -u)" = 0 ]; then SUDO=""; else command -v sudo >/dev/null || die "cần sudo (đặt chủ uid 999 cho khoá SSH)"; SUDO="sudo"; fi
if [ -z "$IP" ]; then
    IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
    [ -n "$IP" ] || IP=$(hostname -I | awk '{print $1}')
fi
[[ "$IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "không xác định được IP (dùng --ip <địa chỉ>)"
info "IP máy này: $IP"
[ -n "$HOST" ] || HOST=$(hostname -f 2>/dev/null || hostname)
[[ "$HOST" =~ ^[A-Za-z0-9.-]+$ ]] || die "tên máy không hợp lệ: $HOST (dùng --host <tên>)"
info "Tên máy:    $HOST"

# ---------------------------------------------------------------- 1. sinh .env
rand() { openssl rand -base64 96 | tr -dc 'A-Za-z0-9' | head -c "${1:-60}"; }
fernet() { openssl rand -base64 32 | tr '+/' '-_'; }       # khoá Fernet = base64 urlsafe của 32 byte

make_env() {   # make_env <thư mục>: tạo <thư mục>/.env từ .env.example nếu chưa có
    local d=$1 key val
    [ -f "$d/.env.example" ] || return 0
    if [ -f "$d/.env" ]; then info "$d/.env đã có — giữ nguyên"; return 0; fi
    ( umask 077
      while IFS= read -r line || [ -n "$line" ]; do
          line=${line//__IP__/$IP}
          line=${line//__HOST__/$HOST}
          if [[ "$line" =~ ^([A-Za-z_]+)=__GEN__$ ]]; then
              key=${BASH_REMATCH[1]}
              case "$key" in
                  MON_CRED_KEY) val=$(fernet) ;;
                  *PASSWORD)    val=$(rand 24) ;;
                  *)            val=$(rand 64) ;;
              esac
              line="$key=$val"
          fi
          printf '%s\n' "$line"
      done < "$d/.env.example" > "$d/.env" )
    chmod 600 "$d/.env"
    info "$d/.env đã tạo (secret ngẫu nhiên, quyền 600)"
}

say "Tạo file .env (secret sinh ngẫu nhiên)"
make_env 06-netbox
if [ "$ALL" = 1 ]; then make_env 07-zabbix; make_env 10-collector; fi

# ---------------------------------------------------------------- 2. IP trong cấu hình
if [ "$IP" != "$OLD_IP" ]; then
    say "Đổi IP $OLD_IP -> $IP trong cấu hình DNS / proxy / check.sh"
    old_re=${OLD_IP//./\\.}                                         # 172\.30\.61\.10  (khớp IP viết thường)
    old_esc='172\\\.30\\\.61\\\.10'                                 # khớp IP viết dạng regex 172\.30\.61\.10 (check.sh)
    new_esc=$(printf '%s' "$IP" | sed 's/\./\\\\./g')
    for f in 08-dns-dhcp/lab.conf 08-dns-dhcp/docker-compose.yml 09-proxy/docker-compose.yml security/check.sh; do
        [ -f "$f" ] || continue
        if grep -q -e "$old_re" -e "$old_esc" "$f"; then
            sed -i -e "s/$old_esc/$new_esc/g" -e "s/$old_re/$IP/g" "$f"
            info "$f"
        fi
    done
fi

# ---------------------------------------------------------------- 3. khoá SSH + thư mục secret
say "Thư mục secret + khoá SSH của NetBox"
mkdir -p 06-netbox/secrets 10-collector/secrets
chmod 700 06-netbox/secrets 10-collector/secrets
if $SUDO test -f 06-netbox/secrets/ssh/id_ed25519; then
    info "khoá SSH đã có — giữ nguyên"
else
    tmp=$(mktemp -d)
    ssh-keygen -q -t ed25519 -N '' -C "netbox-monitor@$(hostname)" -f "$tmp/id_ed25519"
    $SUDO mkdir -p 06-netbox/secrets/ssh
    # uid 999 = user "netbox" trong image: chỉ container đọc được khoá riêng
    $SUDO install -o 999 -g "$(id -g)" -m 400 "$tmp/id_ed25519" 06-netbox/secrets/ssh/id_ed25519
    $SUDO install -o 999 -g "$(id -g)" -m 444 "$tmp/id_ed25519.pub" 06-netbox/secrets/ssh/id_ed25519.pub
    rm -rf "$tmp"
    info "đã tạo khoá ed25519 (khoá công khai hiện ở Monitor -> Settings -> Credentials)"
fi
$SUDO chown 999:"$(id -g)" 06-netbox/secrets/ssh
$SUDO chmod 750 06-netbox/secrets/ssh

# ---------------------------------------------------------------- 4. quyền file
say "Quyền file"
chmod -R go-w . 2>/dev/null || true
chmod 700 security
[ -d 06-netbox/backups ] && chmod 700 06-netbox/backups
mkdir -p "$HOME/lab-config-backup" && chmod 700 "$HOME/lab-config-backup"
info "không file nào group/other ghi được; security/ 700"

if [ "$NOSTART" = 1 ]; then say "Xong (--no-start): chưa build / chạy container"; exit 0; fi

# ---------------------------------------------------------------- 5. chạy
wait_healthy() {   # wait_healthy <thư mục compose> <service> <số giây>
    local cid st i
    cid=$(cd "$1" && docker compose ps -q "$2")
    for ((i = 0; i < $3; i += 10)); do
        st=$(docker inspect -f '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo none)
        [ "$st" = healthy ] && return 0
        sleep 10
    done
    return 1
}

docker network inspect labnet >/dev/null 2>&1 || { docker network create labnet >/dev/null; info "đã tạo mạng labnet"; }

say "NetBox: build image + khởi động (lần đầu 5-15 phút: tải mã NetBox, migrate DB)"
( cd 06-netbox && docker compose up -d --build )
info "chờ NetBox healthy..."
wait_healthy 06-netbox netbox 1500 || die "NetBox chưa healthy sau 25 phút — xem: cd 06-netbox && docker compose logs netbox"
info "NetBox đã chạy"

say "Đăng ký custom script + hẹn HealthCheck mỗi phút"
( cd 06-netbox && docker compose exec -T netbox python manage.py shell < setup/register_scripts.py 2>&1 \
      | grep -E '^\[(OK|FAIL)\]' | sed 's/^/    /' )

if [ "$ALL" = 1 ]; then
    # 07 / 08 / 09 không có trong repo: chỉ cài khi thư mục tồn tại trên máy
    if [ -d 07-zabbix ]; then
        say "Zabbix"
        ( cd 07-zabbix && docker compose up -d )
    fi
    if [ -d 08-dns-dhcp ]; then
        say "DNS nội bộ (dnsmasq, $IP:53)"
        ( cd 08-dns-dhcp && docker compose up -d --build ) || info "DNS không chạy được (cổng 53 trên $IP đã bị chiếm?) — bỏ qua"
    fi
    if [ -d 09-proxy ]; then
        say "Reverse proxy (:80)"
        ( cd 09-proxy && docker compose up -d ) || info "proxy không chạy được (cổng 80 đã bị chiếm?) — bỏ qua"
    fi

    say "Inventory collector: tạo user sync-bot + token (bootstrap một lần)"
    if [ -f 10-collector/secrets/netbox_token ] || $SUDO test -f 10-collector/secrets/netbox_token; then
        info "token sync-bot đã có — giữ nguyên"
    else
        ( cd 10-collector && docker compose build -q )
        # superuser TẠM "install-bootstrap" (mật khẩu unusable, không đăng nhập web được) + token hết hạn 1 giờ,
        # xoá cả hai ngay sau bootstrap; token không ghi ra đĩa, không in ra màn hình.
        # Không dùng admin thật: admin do người cài tự tạo ở trang khởi tạo lần đầu.
        mk='from datetime import timedelta
from django.utils import timezone
from users.models import Token, User
su, _ = User.objects.get_or_create(username="install-bootstrap", defaults={"is_superuser": True, "is_staff": True, "is_active": True})
su.set_unusable_password(); su.save()
t = Token(user=su, version=2, write_enabled=True, description="TEMP collector bootstrap", expires=timezone.now() + timedelta(hours=1))
t.save()
print("TOKEN=nbt_%s.%s" % (t.key, t.token))'
        ADMIN_TOKEN=$(cd 06-netbox && printf '%s\n' "$mk" | docker compose exec -T netbox python manage.py nbshell 2>/dev/null | grep -o 'TOKEN=[^ ]*' | cut -d= -f2)
        [ -n "$ADMIN_TOKEN" ] || die "không tạo được token admin tạm"
        set +e
        ( cd 10-collector && NETBOX_ADMIN_TOKEN="$ADMIN_TOKEN" docker compose run --rm -T --user "$(id -u):$(id -g)" \
              -e NETBOX_ADMIN_TOKEN -v "$ROOT/10-collector/secrets:/out" collector bootstrap --token-out /out/netbox_token )
        rc=$?
        set -e
        unset ADMIN_TOKEN
        ( cd 06-netbox && printf '%s\n' 'from users.models import Token, User; Token.objects.filter(description="TEMP collector bootstrap").delete(); User.objects.filter(username="install-bootstrap").delete()' \
              | docker compose exec -T netbox python manage.py nbshell >/dev/null 2>&1 ) || true
        [ "$rc" = 0 ] || die "bootstrap collector lỗi (rc=$rc)"
        chmod 600 10-collector/secrets/netbox_token
        if [ "$(id -u)" != 1000 ]; then   # container collector chạy uid 1000
            $SUDO chown -R 1000:1000 10-collector/secrets
        fi
        info "đã tạo user sync-bot + token (10-collector/secrets/netbox_token, 600)"
    fi
    ( cd 10-collector && docker compose up -d --build )
fi

# ---------------------------------------------------------------- 6. cron backup
if [ "$CRON" = 1 ]; then
    line="15 2 * * * bash $ROOT/06-netbox/backup.sh >> \$HOME/netbox-backup.log 2>&1"
    if crontab -l 2>/dev/null | grep -qF "06-netbox/backup.sh"; then info "cron backup đã có"
    else (crontab -l 2>/dev/null; echo "$line") | crontab -; info "đã thêm cron backup 02:15 hằng ngày"; fi
fi

# ---------------------------------------------------------------- 7. chốt mã băm + kiểm tra bảo mật
say "Chốt mã băm + kiểm tra bảo mật"
bash security/check.sh --update >/dev/null 2>&1 || true
bash security/check.sh 2>&1 | grep -E '^\[(FAIL|WARN)\]|Kết quả' || true

say "HOÀN TẤT"
info "NetBox:   http://$IP:8888"
info "Lần đầu mở: trang Initial setup yêu cầu tự đặt tên đăng nhập + mật khẩu admin (không có mật khẩu mặc định)."
info "            Làm ngay sau khi cài — trước đó ai vào được trang web cũng tạo được admin."
[ "$ALL" = 1 ] && [ -d 07-zabbix ] && info "Zabbix:  http://$IP:8081   (Admin / zabbix mặc định của Zabbix — đổi ngay)"
info "Sau mỗi lần sửa cấu hình: bash security/check.sh  rồi  bash security/check.sh --update"
