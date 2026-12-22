# Cài lab NetBox (đã tuỳ biến) lên máy mới

Repo chỉ chứa **mã nguồn + cấu hình**. Secret (`.env`, khoá SSH, token) và dữ liệu **không** có trong repo:
`install.sh` tự sinh secret mới, NetBox khởi tạo DB trống và plugin `netbox_monitor` tự tạo cấu hình mặc định
(tag job, template, trigger, hồ sơ giám sát, SSH credential...).

## Yêu cầu máy mới
- Ubuntu 22.04/24.04 (VM thường hoặc WSL2), 4 vCPU, 8 GB RAM, 30 GB đĩa
- Docker Engine + Docker Compose v2, user nằm trong nhóm `docker`
- `git`, `openssl`, `ssh-keygen` (gói `openssh-client`), quyền `sudo`
- Internet lúc build (image NetBox tải mã nguồn NetBox v4.7.5 từ GitHub)

```bash
# Cài Docker nhanh (Ubuntu)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker
```

## Cài đặt
```bash
git clone <địa chỉ repo> docker-lab      # clone NGAY TRONG Linux, không clone qua Windows (lỗi CRLF)
cd docker-lab
bash install.sh                 # chỉ NetBox  -> http://<IP>:8888
bash install.sh --all           # + inventory collector
```
Tuỳ chọn: `--ip <IP>` (mặc định tự dò), `--with-cron` (backup DB 02:15 hằng ngày), `--no-start`.

Lần đầu mở `http://<IP>:8888` → trang **Initial setup**: tự đặt tên đăng nhập + mật khẩu admin (≥ 12 ký tự), rồi đăng nhập bằng tài khoản vừa tạo. Không có mật khẩu mặc định nào trong `.env` hay mã nguồn. Làm ngay sau khi cài: trước khi có admin, ai mở được trang web cũng tạo được admin.

## Sau khi cài
| Việc | Ở đâu |
|---|---|
| Email cảnh báo, Telegram | bỏ comment trong `06-netbox/.env` → `cd 06-netbox && docker compose up -d` |
| Kết nối Zabbix có sẵn (tuỳ chọn) | trên web: **Monitor → Settings → Zabbix** (URL + API token chỉ đọc) → Import hosts from Zabbix |
| Truy cập bằng tên `netbox.lab.internal` | trỏ DNS / file hosts máy client về IP máy này, mở `http://netbox.lab.internal:8888` (repo không kèm DNS nội bộ và reverse proxy) |
| Khoá SSH giám sát agentless | Monitor → Settings → Credentials (SSH): hiện khoá công khai + lệnh mẫu cho máy đích |
| Kiểm tra bảo mật sau mỗi lần sửa | `bash security/check.sh` rồi `bash security/check.sh --update` |

## Cập nhật bản mới từ repo
```bash
git pull
cd 06-netbox && docker compose up -d --build netbox netbox-worker   # khi đổi Dockerfile / configuration.py
# chỉ đổi plugin / script: docker compose restart netbox netbox-worker
bash ../security/check.sh --update
```

## Không đưa lên git
`.env`, `*/secrets/`, `06-netbox/backups/`, `security/manifest.sha256`, các stack `07-zabbix/`, `08-dns-dhcp/`, `09-proxy/` (đã có trong `.gitignore`).
Repo nên để **private**.
