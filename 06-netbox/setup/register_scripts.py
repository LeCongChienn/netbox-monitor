# Khởi tạo phần "chạy tay một lần" của lab trên NetBox mới (install.sh gọi; chạy lại nhiều lần không sao):
#   1. đăng ký 5 custom script trong ./scripts (ScriptModule) -> hiện ở Monitor -> Scan & discovery
#   2. hẹn HealthCheck chạy mỗi 1 phút (không có job này = không giám sát gì cả)
#   3. JOB_RETENTION = 3 ngày (job cũ tự xoá)
# Chạy tay: docker compose exec -T netbox python manage.py shell < setup/register_scripts.py
from django.utils import timezone

from core.models import ConfigRevision
from extras.jobs import ScriptJob
from extras.models import Script, ScriptModule
from users.models import User

FILES = ['health_check.py', 'discovery.py', 'zabbix_sync.py', 'zabbix_import.py', 'network_discovery.py']

for f in FILES:
    m = ScriptModule.objects.filter(file_path=f).first()
    if m is None:
        m = ScriptModule(file_path=f)
        m.save()                      # save() tự sync_classes() -> tạo bản ghi Script
        print(f'[OK] đăng ký script {f}: {", ".join(m.scripts.values_list("name", flat=True))}')
    else:
        m.sync_classes()
        print(f'[OK] script {f} đã có')

hc = Script.objects.filter(module__file_path='health_check.py', name='HealthCheck').first()
# Job định kỳ chạy dưới tài khoản hệ thống monitor-system (không đăng nhập được: mật khẩu unusable, không phải
# superuser) -> cài mới không cần có sẵn admin; admin do người cài tự tạo ở trang khởi tạo lần đầu.
su, created = User.objects.get_or_create(username='monitor-system', defaults={'is_active': True})
if created:
    su.set_unusable_password()
    su.save()
    print('[OK] tạo tài khoản hệ thống monitor-system (chỉ chạy job, không đăng nhập được)')
if hc is None:
    print('[FAIL] không thấy script HealthCheck')
elif hc.jobs.filter(interval__isnull=False, status__in=['pending', 'scheduled', 'running']).exists():
    print('[OK] HealthCheck đã được hẹn chạy định kỳ')
else:
    # notifications=on_failure: chạy mỗi phút, báo "job completed" mỗi lần sẽ làm đầy chuông thông báo
    # name: không đặt thì job mang tên chung "Run Script", khó nhận ra trong danh sách Jobs
    job = ScriptJob.enqueue(instance=hc, name=hc.name, user=su, schedule_at=timezone.now(), interval=1, data={}, commit=True,
                            notifications='on_failure', job_timeout=hc.python_class.job_timeout)
    print(f'[OK] hẹn HealthCheck mỗi 1 phút (job #{job.pk})')

if not ConfigRevision.objects.exists():
    cr = ConfigRevision(data={'JOB_RETENTION': 3}, comment='install.sh: giữ job 3 ngày')
    cr.save()
    cr.activate()
    print('[OK] JOB_RETENTION = 3 ngày')
else:
    print('[OK] config revision đã có — giữ nguyên')
