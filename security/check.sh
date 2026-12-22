#!/usr/bin/env bash
# Kiểm tra bảo mật cho lab: quyền file, toàn vẹn mã nguồn, cứng hoá container, cấu hình NetBox, cổng mở, SSH.
# Chạy sau MỖI lần sửa lab:   ./security/check.sh
# Sau khi sửa hợp lệ (chính mình sửa) thì chốt lại mã băm:   ./security/check.sh --update
# Exit code: 0 = không có FAIL, 1 = có FAIL.
set -u
LAB="$(cd "$(dirname "$0")/.." && pwd)"
cd "$LAB" || exit 2
MANIFEST="$LAB/security/manifest.sha256"
# Bản sao mã băm để ngoài thư mục lab (so chéo, phát hiện ai sửa cả manifest trong lab)
MANIFEST_COPY="$HOME/lab-config-backup/manifest.sha256"

fails=0; warns=0
ok()   { printf '[OK]   %s\n' "$*"; }
fail() { printf '[FAIL] %s\n' "$*"; fails=$((fails+1)); }
warn() { printf '[WARN] %s\n' "$*"; warns=$((warns+1)); }
section() { printf '\n━━ %s ━━\n' "$*"; }

# Danh sách file mã nguồn / cấu hình cần giữ nguyên vẹn
src_files() {
    find . -type f \( -name '*.py' -o -name '*.html' -o -name '*.yml' -o -name '*.yaml' -o -name '*.conf' -o -name '*.sh' \
        -o -name 'Dockerfile' -o -name '*.txt' -o -name '.dockerignore' -o -name '*.js' -o -name '*.css' \) \
        -not -path '*/__pycache__/*' -not -path './security/manifest.sha256' | LC_ALL=C sort
}

if [ "${1:-}" = "--update" ]; then
    src_files | xargs -d '\n' sha256sum > "$MANIFEST"
    chmod 600 "$MANIFEST"
    mkdir -p "$(dirname "$MANIFEST_COPY")" && chmod 700 "$(dirname "$MANIFEST_COPY")"
    cp "$MANIFEST" "$MANIFEST_COPY" && chmod 600 "$MANIFEST_COPY"
    echo "Đã chốt mã băm $(wc -l < "$MANIFEST") file -> $MANIFEST (+ bản sao $MANIFEST_COPY)"
    exit 0
fi

# ---------------------------------------------------------------------------------------------------
section "Quyền file trên máy chủ"
for f in */.env; do
    p=$(stat -c %a "$f"); [ "$p" = 600 ] && ok "$f = 600" || fail "$f = $p (phải 600: chứa mật khẩu)"
done
bad=$(find . \( -name '*.sql.gz' -o -name '*.tgz' -o -name '*.sql' \) -perm /077 2>/dev/null)
[ -z "$bad" ] && ok "backup DB chỉ chủ sở hữu đọc được" || fail "backup đọc được bởi người khác: $bad"
bad=$(find . -perm /022 -not -type l 2>/dev/null | head -5)
[ -z "$bad" ] && ok "không có file/thư mục group/other ghi được" || fail "group/other ghi được: $bad"
home=$(stat -c %a "$HOME"); case "$home" in 7[05]0) ok "home $HOME = $home";; *) fail "home $HOME = $home (người khác vào được)";; esac
own=$(find . -path ./06-netbox/secrets/ssh -prune -o -not -user "$(id -un)" -print 2>/dev/null | head -3)
[ -z "$own" ] && ok "mọi file thuộc $(id -un)" || warn "file không thuộc $(id -un): $own"

# ---------------------------------------------------------------------------------------------------
section "Khoá SSH & secret của plugin giám sát"
S=06-netbox/secrets
if [ -d "$S" ]; then
    p=$(stat -c %a "$S"); [ "$p" = 700 ] && ok "$S = 700" || fail "$S = $p (phải 700)"
    if [ -d "$S/ssh" ]; then
        p=$(stat -c '%a %u' "$S/ssh"); [ "$p" = "750 999" ] && ok "$S/ssh = 750, chủ uid 999 (user netbox)" \
            || fail "$S/ssh = $p (phải 750, chủ 999)"
        for k in "$S"/ssh/*; do
            [ -e "$k" ] || continue
            case "$k" in
                *.pub) p=$(stat -c %a "$k"); [ "$p" = 444 ] || [ "$p" = 644 ] && ok "$k = $p (khoá công khai)" || fail "$k = $p";;
                *) p=$(stat -c '%a %u' "$k")
                   case "$p" in "400 999"|"600 999") ok "$k = ${p% *}, chỉ user netbox đọc được";;
                                *) fail "khoá riêng $k = $p (phải 400/600, chủ 999)";; esac;;
            esac
        done
    fi
    grep -qx 'secrets/' 06-netbox/.dockerignore && ok "secrets/ không vào build context (.dockerignore)" \
        || fail "06-netbox/.dockerignore thiếu 'secrets/' (khoá có thể lọt vào image)"
fi
[ "$(grep -c '^MON_CRED_KEY=.\{40,\}' 06-netbox/.env)" = 1 ] && ok "MON_CRED_KEY có trong .env (mã hoá secret trong DB)" \
    || warn "thiếu MON_CRED_KEY trong 06-netbox/.env -> secret SSH mã hoá bằng khoá suy ra từ SECRET_KEY"
if docker ps --format '{{.Names}}' | grep -qx netbox-netbox-1; then
    v=$(docker exec -i netbox-netbox-1 python manage.py shell 2>/dev/null <<'EOF'
from django.db.models import Q
from netbox_monitor.models import SshCredential, SshHostKey
plain = Q()
for f in ('password', 'private_key', 'passphrase'):
    plain |= Q(**{f + '__gt': ''}) & ~Q(**{f + '__startswith': 'enc1:'})
print('PLAIN', SshCredential.objects.filter(plain).count())
print('MISMATCH', SshHostKey.objects.exclude(mismatch='').count())
EOF
)
    n=$(echo "$v" | awk '$1=="PLAIN"{print $2}')
    [ "$n" = 0 ] && ok "mọi secret SSH trong DB đã mã hoá (enc1:)" || fail "${n:-?} SSH credential lưu secret dạng chữ thường"
    n=$(echo "$v" | awk '$1=="MISMATCH"{print $2}')
    [ "${n:-0}" = 0 ] && ok "không có host key SSH bị đổi" || fail "$n máy có host key SSH bị đổi (xem Monitor -> SSH host keys)"
fi

# ---------------------------------------------------------------------------------------------------
section "Inventory collector (10-collector) & backup"
C=10-collector
if [ -d "$C" ]; then
    if [ -d "$C/secrets" ]; then
        p=$(stat -c %a "$C/secrets"); [ "$p" = 700 ] && ok "$C/secrets = 700" || fail "$C/secrets = $p (phải 700)"
        bad=$(find "$C/secrets" -type f -perm /077 2>/dev/null)
        [ -z "$bad" ] && ok "secret của collector chỉ chủ sở hữu đọc được" || fail "secret collector lộ quyền: $bad"
    fi
    for k in 'secrets/' '.env' 'config.yaml'; do
        grep -qx "$k" "$C/.dockerignore" && ok "$C/.dockerignore có '$k'" || fail "$C/.dockerignore thiếu '$k' (secret lọt vào image)"
    done
    for k in 'read_only: true' 'cap_drop: \[ALL\]' 'no-new-privileges:true' 'secrets:/run/secrets:ro' 'config.yaml:ro'; do
        grep -q "$k" "$C/docker-compose.yml" && ok "collector compose: $k" || fail "collector compose thiếu: $k"
    done
    # mật khẩu / token chỉ được khai báo qua *_env / *_file / *_keyring, không ghi thẳng vào config
    lit=$(grep -nE '^[[:space:]-]*(password|token|token_secret|secret|api_key)[[:space:]]*:' "$C"/config*.yaml 2>/dev/null)
    [ -z "$lit" ] && ok "config collector không chứa secret dạng chữ thường" || fail "config collector ghi thẳng secret: $lit"
    grep -q "def delete\|'DELETE'" "$C/collector/netbox.py" && fail "NetBox client của collector có lệnh xoá" \
        || ok "NetBox client của collector không có lệnh xoá"
fi
if echo "$(docker ps --format '{{.Names}}')" | grep -qx netbox-netbox-1; then
    v=$(docker exec -i netbox-netbox-1 python manage.py shell 2>/dev/null <<'EOF'
from users.models import User, ObjectPermission
u = User.objects.filter(username='sync-bot').first()
if u:
    print('BOTSUPER', bool(u.is_superuser or getattr(u, 'is_staff', False)))
    print('BOTDEL', ObjectPermission.objects.filter(users=u, actions__contains=['delete']).count())
EOF
)
    if ! echo "$v" | grep -q BOTSUPER; then warn "không kiểm tra được quyền sync-bot (chưa bootstrap?)"
    else
        echo "$v" | grep -qx 'BOTSUPER False' && ok "sync-bot không phải superuser/staff" || fail "sync-bot là superuser/staff"
        echo "$v" | grep -qx 'BOTDEL 0' && ok "sync-bot không có quyền delete" || fail "sync-bot có quyền delete"
    fi
fi
last=$(find 06-netbox/backups -maxdepth 1 -name 'netbox-2*.sql.gz' -mtime -2 2>/dev/null | head -1)
[ -n "$last" ] && ok "có backup DB trong 48 giờ qua ($last)" || warn "không có backup DB trong 48 giờ (06-netbox/backup.sh + cron)"
crontab -l 2>/dev/null | grep -q '06-netbox/backup.sh' && ok "cron backup hằng ngày đã cài" || warn "chưa cài cron backup hằng ngày"

# ---------------------------------------------------------------------------------------------------
section "Toàn vẹn mã nguồn (sha256)"
if [ ! -f "$MANIFEST" ]; then
    warn "chưa có manifest -> chạy ./security/check.sh --update sau khi đã rà mã nguồn"
else
    if [ -f "$MANIFEST_COPY" ] && ! cmp -s "$MANIFEST" "$MANIFEST_COPY"; then
        fail "manifest trong lab khác bản sao $MANIFEST_COPY (manifest bị sửa?)"
    fi
    changed=$(sha256sum --quiet -c "$MANIFEST" 2>/dev/null | sed 's/: .*//')
    new=$(comm -13 <(awk '{print $2}' "$MANIFEST" | LC_ALL=C sort) <(src_files))
    if [ -z "$changed" ] && [ -z "$new" ]; then ok "$(wc -l < "$MANIFEST") file khớp mã băm đã chốt"
    else
        for f in $changed; do fail "file bị sửa/xoá so với lần chốt: $f"; done
        for f in $new; do fail "file mới chưa chốt: $f"; done
        echo "       -> nếu chính bạn sửa: rà lại rồi chạy ./security/check.sh --update"
    fi
fi

# ---------------------------------------------------------------------------------------------------
section "Container"
running=$(docker ps --format '{{.Names}}')
insp() { docker inspect -f "$2" "$1" 2>/dev/null; }
workers=$(echo "$running" | grep '^netbox-netbox-worker-' | sort | tr '\n' ' '); workers=${workers:-netbox-netbox-worker-1}
for c in netbox-netbox-1 $workers netbox-nginx-1 netbox-docker-proxy-1 dns-dnsmasq-1 proxy-proxy-1 \
         collector-collector-1; do
    echo "$running" | grep -qx "$c" || { warn "$c không chạy"; continue; }
    ro=$(insp "$c" '{{.HostConfig.ReadonlyRootfs}}')
    nnp=$(insp "$c" '{{.HostConfig.SecurityOpt}}')
    caps=$(insp "$c" '{{.HostConfig.CapDrop}}')
    priv=$(insp "$c" '{{.HostConfig.Privileged}}')
    [ "$priv" = false ] || fail "$c chạy privileged"
    [ "$ro" = true ] && ok "$c: root filesystem chỉ đọc" || fail "$c: root filesystem ghi được"
    case "$nnp" in *no-new-privileges*) ok "$c: no-new-privileges";; *) fail "$c: thiếu no-new-privileges";; esac
    case "$caps" in *ALL*) ok "$c: cap_drop ALL";; *) fail "$c: chưa cap_drop ALL";; esac
done
for c in netbox-netbox-1 $workers; do
    echo "$running" | grep -qx "$c" || continue
    rw=$(docker inspect -f '{{range .Mounts}}{{if and (eq .Type "bind") .RW}}{{.Destination}} {{end}}{{end}}' "$c")
    [ -z "$rw" ] && ok "$c: mọi bind mount (plugin/script/template) chỉ đọc" || fail "$c: bind mount ghi được: $rw"
    for p in /opt/netbox/netbox/netbox/settings.py /opt/netbox/netbox/netbox/configuration.py \
             /opt/netbox/venv/bin/python /opt/netbox/plugins/netbox_monitor/__init__.py /opt/netbox/custom-scripts/health_check.py; do
        if docker exec "$c" sh -c "touch -c '$p' 2>/dev/null"; then fail "$c: process NetBox ghi được $p"
        else ok "$c: không ghi được $p"; fi
    done
done
if echo "$running" | grep -qx netbox-docker-proxy-1; then
    env=$(docker inspect -f '{{range .Config.Env}}{{.}} {{end}}' netbox-docker-proxy-1)
    case "$env" in *"POST=0"*) ok "docker-proxy: chặn lệnh ghi (POST=0)";; *) fail "docker-proxy cho phép POST";; esac
    for k in EXEC IMAGES NETWORKS VOLUMES SERVICES SECRETS; do
        case "$env" in *" $k=1"*|"$k=1"*) fail "docker-proxy mở $k";; esac
    done
fi
sock=$(docker ps -q | xargs docker inspect -f '{{.Name}} {{range .Mounts}}{{.Source}} {{end}}' | grep docker.sock | awk '{print $1}' | tr -d /)
[ "$sock" = "netbox-docker-proxy-1" ] || [ -z "$sock" ] && ok "chỉ docker-proxy được mount docker.sock" || fail "container khác mount docker.sock: $sock"

# ---------------------------------------------------------------------------------------------------
section "Redis / Postgres"
if echo "$running" | grep -qx netbox-redis-1; then
    r=$(docker exec -e REDISCLI_AUTH= netbox-redis-1 redis-cli ping 2>&1)
    case "$r" in *NOAUTH*|*"Authentication required"*) ok "Redis bắt buộc mật khẩu";; *) fail "Redis không cần mật khẩu ($r)";; esac
fi
pub=$(docker ps --format '{{.Names}} {{.Ports}}' | grep -E 'postgres|zabbix-db|redis' | grep -- '->' || true)
[ -z "$pub" ] && ok "DB/Redis không publish cổng ra ngoài" || fail "DB/Redis publish cổng: $pub"

# ---------------------------------------------------------------------------------------------------
section "NetBox"
if echo "$running" | grep -qx netbox-netbox-1; then
    out=$(docker exec -i netbox-netbox-1 python manage.py shell 2>/dev/null <<'EOF'
from django.conf import settings as s
from users.models import User, Token
from django.utils import timezone
print('HOSTS', '*' in s.ALLOWED_HOSTS)
print('LOGIN', s.LOGIN_REQUIRED)
print('DEBUG', s.DEBUG)
print('EXEMPT', bool(s.EXEMPT_VIEW_PERMISSIONS))
print('MINLEN', min([v.get('OPTIONS', {}).get('min_length', 8) for v in s.AUTH_PASSWORD_VALIDATORS if 'MinimumLength' in v['NAME']] or [0]))
print('TIMEOUT', s.LOGIN_TIMEOUT)
print('SUPERS', User.objects.filter(is_superuser=True, is_active=True).count())
print('TOKNOEXP', Token.objects.filter(write_enabled=True, expires__isnull=True).count())
EOF
)
    g() { echo "$out" | awk -v k="$1" '$1==k{print $2}'; }
    [ "$(g HOSTS)" = False ] && ok "ALLOWED_HOSTS không dùng '*'" || fail "ALLOWED_HOSTS = '*'"
    [ "$(g LOGIN)" = True ] && ok "LOGIN_REQUIRED = True" || fail "LOGIN_REQUIRED tắt (xem không cần đăng nhập)"
    [ "$(g DEBUG)" = False ] && ok "DEBUG = False" || fail "DEBUG đang bật"
    [ "$(g EXEMPT)" = False ] && ok "EXEMPT_VIEW_PERMISSIONS rỗng" || fail "EXEMPT_VIEW_PERMISSIONS mở quyền xem"
    m=$(g MINLEN); [ "${m:-0}" -ge 12 ] && ok "mật khẩu tối thiểu $m ký tự" || fail "mật khẩu tối thiểu ${m:-?} ký tự (< 12)"
    t=$(g TIMEOUT); [ "$t" != None ] && ok "phiên đăng nhập hết hạn sau ${t}s" || warn "phiên đăng nhập không tự hết hạn (LOGIN_TIMEOUT)"
    s=$(g SUPERS); [ "${s:-9}" -le 2 ] && ok "$s superuser đang hoạt động" || warn "$s superuser (nên ≤ 2)"
    n=$(g TOKNOEXP); [ "${n:-0}" = 0 ] && ok "không có API token ghi mà không hết hạn" || warn "$n API token có quyền ghi nhưng không hết hạn"
fi

# ---------------------------------------------------------------------------------------------------
section "Web (header + chống dò mật khẩu)"
h=$(curl -s -o /dev/null -D - --max-time 5 http://127.0.0.1:8888/login/ 2>/dev/null)
if [ -z "$h" ]; then warn "không gọi được http://127.0.0.1:8888"
else
    for k in X-Frame-Options X-Content-Type-Options Referrer-Policy; do
        echo "$h" | grep -qi "^$k:" && ok "header $k" || fail "thiếu header $k"
    done
    echo "$h" | grep -qiE '^Server: nginx/[0-9]' && fail "nginx lộ phiên bản (server_tokens)" || ok "nginx không lộ phiên bản"
fi
if grep -q 'limit_req ' 06-netbox/nginx.conf; then ok "nginx giới hạn tần suất /login/ (chống brute force)"
else fail "nginx chưa giới hạn tần suất đăng nhập"; fi
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8888/extras/scripts/1/source/)
[ "$code" = 403 ] && ok "tab Source của script bị chặn (403)" || fail "tab Source của script truy cập được (HTTP $code)"
if echo "$running" | grep -qx netbox-netbox-1; then
    docker exec netbox-netbox-1 grep -q script_source /opt/netbox/netbox/templates/extras/script/base.html \
        && fail "trang Script còn hiện tab Source" || ok "trang Script không hiện tab Source"
    v=$(docker exec -i netbox-netbox-1 python manage.py shell 2>/dev/null <<'EOF'
from extras.models import CustomField
cf = CustomField.objects.filter(name='mon_snmp_community').first()
print('SNMPCF', cf.ui_visible if cf else 'none', cf.ui_editable if cf else 'none')
print('DUPCF', CustomField.objects.filter(name__in=['mon_cpu','mon_mem','mon_disk','mon_uptime','mon_message','mon_ifaces','mon_checked','mon_speed']).exclude(ui_visible='hidden').count())
EOF
)
    echo "$v" | grep -q '^SNMPCF hidden hidden' && ok "SNMP community (custom field) không hiện/không sửa trên web" \
        || fail "SNMP community hiện dạng chữ thường trên web ($(echo "$v" | grep SNMPCF))"
    [ "$(echo "$v" | awk '$1=="DUPCF"{print $2}')" = 0 ] && ok "không có custom field mon_* hiển thị trùng tab Monitoring" \
        || warn "còn custom field mon_* hiển thị trùng tab Monitoring"
fi

# ---------------------------------------------------------------------------------------------------
section "Cổng đang mở trên máy chủ"
# Cổng SSH thật của máy (sshd -T), cấu hình sshd được kiểm ở mục SSH bên dưới
sshp=$(sudo -n sshd -T 2>/dev/null | awk '$1=="port"{printf "%s|", $2}'); sshp=${sshp%|}; sshp=${sshp:-22}
# Thêm cổng riêng của máy bằng biến EXTRA_ALLOWED_PORTS="9100|161" (regex, cách nhau bởi |)
extra=${EXTRA_ALLOWED_PORTS:+|0\.0\.0\.0:(${EXTRA_ALLOWED_PORTS})}
allowed='^(192\.168\.234\.219:53|0\.0\.0\.0:80|0\.0\.0\.0:8888|0\.0\.0\.0:8081|0\.0\.0\.0:10051|0\.0\.0\.0:('"$sshp"')'"$extra"'|127\.0\.0\.5[34](%lo)?:53|127\.0\.0\.1:[0-9]+|\[::1\]:[0-9]+)$'
while read -r addr; do
    a=${addr/\[::\]/0.0.0.0}
    [[ "$a" =~ $allowed ]] && ok "cổng $addr (đã biết)" || warn "cổng $addr chưa có trong danh sách cho phép"
done < <(ss -tlnH | awk '{print $4}' | sort -u)

# ---------------------------------------------------------------------------------------------------
section "SSH"
if systemctl is-active --quiet ssh 2>/dev/null || pgrep -x sshd >/dev/null; then
    cfg=$(sudo -n sshd -T 2>/dev/null)
    if [ -z "$cfg" ]; then warn "không đọc được cấu hình sshd (cần sudo)"
    else
        echo "$cfg" | grep -qx 'permitrootlogin no' && ok "SSH chặn đăng nhập root" || fail "SSH cho phép đăng nhập root"
        echo "$cfg" | grep -qx 'passwordauthentication no' && ok "SSH chỉ nhận khoá" || warn "SSH còn nhận mật khẩu"
        m=$(echo "$cfg" | awk '$1=="maxauthtries"{print $2}'); [ "${m:-6}" -le 3 ] && ok "SSH MaxAuthTries $m" || warn "SSH MaxAuthTries ${m:-?} (> 3)"
    fi
else ok "sshd không chạy"; fi
if sudo -n true 2>/dev/null; then warn "sudo không hỏi mật khẩu: ai chiếm được user $(id -un) là có root"; fi

# ---------------------------------------------------------------------------------------------------
printf '\n━━ Kết quả: %d FAIL · %d WARN ━━\n' "$fails" "$warns"
[ "$fails" -eq 0 ]
