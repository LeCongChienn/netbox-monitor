"""Dữ liệu giám sát kiểu Zabbix, tách riêng khỏi dữ liệu phần cứng của NetBox.

  MonitorTemplate : bộ trigger, tự áp cho host theo Platform / Role / Tag hoặc gán trực tiếp (giống Template Zabbix)
  Trigger         : điều kiện trên một item (vd. cpu > 85 trong 5 phút) + mức độ nghiêm trọng
  Problem         : sự cố phát sinh từ trigger: bắt đầu / hồi phục / acknowledge
  Maintenance     : khung giờ bảo trì (không gửi mail / không tạo problem)
  Action          : quy tắc gửi email (mức độ tối thiểu, hồi phục, nhắc lại)
  Item / History / Trend : giá trị đo mới nhất, lịch sử thô và tổng hợp theo giờ (không có changelog)

Host = Device hoặc Virtual Machine của NetBox (gắn tag "monitor"), tham chiếu bằng GenericForeignKey/ForeignKey,
không thêm cột nào vào bảng của NetBox.
"""
from django.conf import settings
from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models
from django.urls import reverse
from django.utils import timezone

from netbox.models import NetBoxModel

from .choices import (
    MaintenanceModeChoices, OperatorChoices, SeverityChoices, SEVERITY_LEVEL,
)


class MonitorTemplate(NetBoxModel):
    name = models.CharField('name', max_length=100, unique=True)
    description = models.CharField('description', max_length=200, blank=True)
    apply_to_all = models.BooleanField('apply to all hosts', default=False,
                                       help_text='Áp cho mọi Device/VM gắn tag monitor')
    platforms = models.ManyToManyField('dcim.Platform', blank=True, related_name='monitor_templates',
                                       verbose_name='platform')
    roles = models.ManyToManyField('dcim.DeviceRole', blank=True, related_name='monitor_templates',
                                   verbose_name='role')
    match_tags = models.ManyToManyField('extras.Tag', blank=True, related_name='monitor_templates',
                                        verbose_name='host tags')
    devices = models.ManyToManyField('dcim.Device', blank=True, related_name='monitor_templates',
                                     verbose_name='device')
    virtual_machines = models.ManyToManyField('virtualization.VirtualMachine', blank=True,
                                              related_name='monitor_templates', verbose_name='virtual machine')
    web_checks = models.ManyToManyField('WebCheck', blank=True, related_name='monitor_templates',
                                        verbose_name='web check')
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('name',)
        verbose_name = 'monitor template'
        verbose_name_plural = 'monitor templates'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:monitortemplate', args=[self.pk])


class Trigger(NetBoxModel):
    template = models.ForeignKey(MonitorTemplate, on_delete=models.CASCADE, null=True, blank=True,
                                 related_name='triggers')
    device = models.ForeignKey('dcim.Device', on_delete=models.CASCADE, null=True, blank=True,
                               related_name='monitor_triggers')
    virtual_machine = models.ForeignKey('virtualization.VirtualMachine', on_delete=models.CASCADE, null=True,
                                        blank=True, related_name='monitor_triggers')
    web_check = models.ForeignKey('WebCheck', on_delete=models.CASCADE, null=True, blank=True,
                                  related_name='triggers')
    name = models.CharField('name', max_length=200,
                            help_text='Có thể dùng {key} (phần trong ngoặc của item), {value}, {threshold}, {host}')
    item_key = models.CharField('item key', max_length=150,
                                help_text='vd. cpu, mem, disk[*], if.status[*], tcp.port[22], available. '
                                          'Dấu * khớp mọi giá trị')
    operator = models.CharField('operator', max_length=4, choices=OperatorChoices, default=OperatorChoices.GT)
    threshold = models.FloatField('threshold')
    duration = models.PositiveIntegerField('duration (min)', default=0,
                                           help_text='Điều kiện phải đúng liên tục bấy nhiêu phút; 0 = ngay lập tức')
    recovery_threshold = models.FloatField('recovery threshold', null=True, blank=True,
                                           help_text='Bỏ trống = hồi phục ngay khi điều kiện hết đúng')
    severity = models.CharField('severity', max_length=10, choices=SeverityChoices, default=SeverityChoices.WARNING)
    enabled = models.BooleanField('enabled', default=True)
    description = models.CharField('description', max_length=200, blank=True)
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('template', 'item_key', 'threshold')
        verbose_name = 'trigger'
        verbose_name_plural = 'triggers'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:trigger', args=[self.pk])

    def get_severity_color(self):
        return SeverityChoices.colors.get(self.severity)

    @property
    def owner(self):
        return self.template or self.device or self.virtual_machine or self.web_check

    @property
    def expression(self):
        expr = f'{self.item_key} {self.get_operator_display()} {self.threshold:g}'
        if self.duration:
            expr += f' for {self.duration}m'
        return expr

    def clean(self):
        super().clean()
        owners = [x for x in (self.template, self.device, self.virtual_machine, self.web_check) if x]
        if len(owners) != 1:
            raise ValidationError('Select exactly one assignment: template, device, virtual machine or web check.')


class Maintenance(NetBoxModel):
    name = models.CharField('name', max_length=100)
    description = models.CharField('description', max_length=200, blank=True)
    start = models.DateTimeField('start')
    end = models.DateTimeField('end')
    mode = models.CharField('mode', max_length=10, choices=MaintenanceModeChoices,
                            default=MaintenanceModeChoices.NO_ALERT)
    devices = models.ManyToManyField('dcim.Device', blank=True, related_name='monitor_maintenances')
    virtual_machines = models.ManyToManyField('virtualization.VirtualMachine', blank=True,
                                              related_name='monitor_maintenances')
    sites = models.ManyToManyField('dcim.Site', blank=True, related_name='monitor_maintenances')
    clusters = models.ManyToManyField('virtualization.Cluster', blank=True, related_name='monitor_maintenances')
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('-start',)
        verbose_name = 'maintenance'
        verbose_name_plural = 'maintenances'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:maintenance', args=[self.pk])

    def get_mode_color(self):
        return MaintenanceModeChoices.colors.get(self.mode)

    @property
    def is_active(self):
        now = timezone.now()
        return self.start <= now <= self.end

    def clean(self):
        super().clean()
        if self.start and self.end and self.end <= self.start:
            raise ValidationError({'end': 'End time must be after start time.'})


class Action(NetBoxModel):
    name = models.CharField('name', max_length=100, unique=True)
    enabled = models.BooleanField('enabled', default=True)
    min_severity = models.CharField('minimum severity', max_length=10, choices=SeverityChoices,
                                    default=SeverityChoices.WARNING)
    notify_recovery = models.BooleanField('notify on recovery', default=True)
    repeat_minutes = models.PositiveIntegerField(
        'repeat interval (min)', default=0,
        help_text='Gửi lại nếu problem vẫn mở và chưa ai acknowledge; 0 = không nhắc lại')
    contact_role = models.ForeignKey('tenancy.ContactRole', on_delete=models.SET_NULL, null=True, blank=True,
                                     related_name='+', verbose_name='contact role',
                                     help_text='Gửi cho contact có vai trò này trên host (hoặc rack/site/cluster cha)')
    emails = models.TextField('additional emails', blank=True, help_text='Mỗi dòng / dấu phẩy một địa chỉ')
    send_email = models.BooleanField('send email', default=True)
    telegram_chat_ids = models.CharField(
        'Telegram chat ID', max_length=200, blank=True,
        help_text='Cách nhau bởi dấu phẩy; cần TELEGRAM_BOT_TOKEN trong .env. Nhóm: ID âm (vd. -100123...)')
    webhook_url = models.URLField('webhook URL', blank=True,
                                  help_text='POST JSON danh sách sự kiện (Slack/Teams/n8n/hệ thống riêng)')
    description = models.CharField('description', max_length=200, blank=True)
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('name',)
        verbose_name = 'action'
        verbose_name_plural = 'actions'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:action', args=[self.pk])

    def get_min_severity_color(self):
        return SeverityChoices.colors.get(self.min_severity)

    @property
    def email_list(self):
        return [e.strip() for e in self.emails.replace(',', '\n').splitlines() if e.strip()]

    @property
    def telegram_list(self):
        return [c.strip() for c in self.telegram_chat_ids.split(',') if c.strip()]


class SnmpCredential(NetBoxModel):
    """Thông tin xác thực SNMP dùng chung (v2c community hoặc v3 USM). Mật khẩu không hiện trên giao diện / API."""
    VERSIONS = (('2c', 'SNMP v2c'), ('3', 'SNMP v3'))
    SEC_LEVELS = (('noAuthNoPriv', 'noAuthNoPriv'), ('authNoPriv', 'authNoPriv'), ('authPriv', 'authPriv'))
    AUTH = (('MD5', 'MD5'), ('SHA', 'SHA1'), ('SHA224', 'SHA224'), ('SHA256', 'SHA256'), ('SHA384', 'SHA384'),
            ('SHA512', 'SHA512'))
    PRIV = (('DES', 'DES'), ('3DES', '3DES'), ('AES', 'AES128'), ('AES192', 'AES192'), ('AES256', 'AES256'))

    name = models.CharField('name', max_length=100, unique=True)
    version = models.CharField('version', max_length=2, choices=VERSIONS, default='2c')
    community = models.CharField('community', max_length=100, blank=True, help_text='Chỉ dùng cho v2c')
    security_name = models.CharField('v3 user', max_length=100, blank=True)
    security_level = models.CharField('v3 security level', max_length=12, choices=SEC_LEVELS, default='authPriv')
    auth_protocol = models.CharField('v3 auth protocol', max_length=6, choices=AUTH, default='SHA')
    auth_password = models.CharField('v3 auth password', max_length=100, blank=True)
    priv_protocol = models.CharField('v3 privacy protocol', max_length=6, choices=PRIV, default='AES')
    priv_password = models.CharField('v3 privacy password', max_length=100, blank=True)
    port = models.PositiveIntegerField('UDP port', default=161)
    timeout = models.PositiveSmallIntegerField('timeout (s)', default=2)
    retries = models.PositiveSmallIntegerField('retries', default=1)
    description = models.CharField('description', max_length=200, blank=True)
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('name',)
        verbose_name = 'SNMP credential'
        verbose_name_plural = 'SNMP credentials'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:snmpcredential', args=[self.pk])

    @property
    def summary(self):
        if self.version == '2c':
            return f'v2c · community {"set" if self.community else "EMPTY"} · UDP {self.port}'
        return f'v3 · user {self.security_name or "?"} · {self.security_level} · UDP {self.port}'

    def clean(self):
        super().clean()
        if self.version == '2c' and not self.community:
            raise ValidationError({'community': 'SNMP v2c requires a community.'})
        if self.version == '3':
            if not self.security_name:
                raise ValidationError({'security_name': 'SNMP v3 requires a user.'})
            if self.security_level != 'noAuthNoPriv' and len(self.auth_password) < 8:
                raise ValidationError({'auth_password': 'Auth password must be at least 8 characters.'})
            if self.security_level == 'authPriv' and len(self.priv_password) < 8:
                raise ValidationError({'priv_password': 'Privacy password must be at least 8 characters.'})

    def as_spec(self):
        """Dạng dict truyền cho bộ thu thập (không chứa đối tượng ORM)."""
        return {'version': self.version, 'community': self.community, 'user': self.security_name,
                'level': self.security_level, 'auth_proto': self.auth_protocol, 'auth_key': self.auth_password,
                'priv_proto': self.priv_protocol, 'priv_key': self.priv_password, 'port': self.port,
                'timeout': self.timeout, 'retries': self.retries, 'name': self.name}


SSH_KEY_NAME_RE = r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'


class SshCredential(NetBoxModel):
    """Tài khoản SSH để giám sát / thu thập cấu hình (agentless, chỉ cần cổng SSH).

    Hai cách lưu bí mật:
      key_file  : private key là FILE trên máy chủ NetBox (06-netbox/secrets/ssh/<tên>, mount chỉ đọc) -> DB chỉ
                  lưu tên file. Lộ DB / backup không lộ khoá. (Khuyên dùng)
      password / private_key : lưu trong DB, MÃ HOÁ bằng MON_CRED_KEY (.env), chỉ GHI được qua form / API.
    Host key của máy đích được ghi nhớ lần đầu (SshHostKey); đổi khác -> từ chối kết nối, không gửi mật khẩu.
    """
    AUTH = (('key_file', 'Private key file on the NetBox server'), ('private_key', 'Private key (stored encrypted)'),
            ('password', 'Password (stored encrypted)'))
    SECRET_FIELDS = ('password', 'private_key', 'passphrase')

    name = models.CharField('name', max_length=100, unique=True)
    username = models.CharField('username', max_length=64)
    auth_type = models.CharField('authentication', max_length=12, choices=AUTH, default='key_file')
    key_file = models.CharField(
        'key file name', max_length=100, blank=True,
        validators=[RegexValidator(SSH_KEY_NAME_RE, 'Only a file name (letters, digits, . _ -), no path.')],
        help_text='Tên file trong 06-netbox/secrets/ssh/ (vd. id_ed25519). Không nhập đường dẫn.')
    password = models.TextField('password', blank=True)          # mã hoá (crypto.encrypt)
    private_key = models.TextField('private key', blank=True)    # mã hoá
    passphrase = models.TextField('key passphrase', blank=True)  # mã hoá
    port = models.PositiveIntegerField('SSH port', default=22)
    timeout = models.PositiveSmallIntegerField('timeout (s)', default=8)
    description = models.CharField('description', max_length=200, blank=True)
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('name',)
        verbose_name = 'SSH credential'
        verbose_name_plural = 'SSH credentials'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:sshcredential', args=[self.pk])

    @property
    def summary(self):
        secret = {'key_file': f'key file {self.key_file or "?"}',
                  'private_key': 'private key ' + ('set' if self.private_key else 'EMPTY'),
                  'password': 'password ' + ('set' if self.password else 'EMPTY')}[self.auth_type]
        return f'{self.username}@:{self.port} · {secret}'

    def clean(self):
        super().clean()
        if self.auth_type == 'key_file' and not self.key_file:
            raise ValidationError({'key_file': 'Enter the key file name.'})
        if self.auth_type == 'password' and not self.password:
            raise ValidationError({'password': 'Enter the password.'})
        if self.auth_type == 'private_key' and not self.private_key:
            raise ValidationError({'private_key': 'Paste the private key.'})
        if not 0 < self.port < 65536:
            raise ValidationError({'port': 'Invalid port.'})

    def save(self, *args, **kwargs):
        from .crypto import encrypt
        for f in self.SECRET_FIELDS:                      # không bao giờ lưu bí mật dạng chữ thường
            setattr(self, f, encrypt(getattr(self, f)))
        if self.auth_type != 'password':
            self.password = ''
        if self.auth_type != 'private_key':
            self.private_key = ''
        if self.auth_type == 'password':
            self.passphrase = ''
        super().save(*args, **kwargs)

    def serialize_object(self, *args, **kwargs):
        """Changelog không chứa bí mật (kể cả dạng mã hoá)."""
        data = super().serialize_object(*args, **kwargs)
        for f in self.SECRET_FIELDS:
            if data.get(f):
                data[f] = '********'
        return data

    def as_spec(self):
        """Dict cho bộ thu thập SSH (giải mã tại chỗ, không lưu lại ở đâu)."""
        from .crypto import decrypt
        return {'name': self.name, 'username': self.username, 'auth': self.auth_type, 'key_file': self.key_file,
                'password': decrypt(self.password), 'private_key': decrypt(self.private_key),
                'passphrase': decrypt(self.passphrase), 'port': self.port, 'timeout': self.timeout}


class SshHostKey(NetBoxModel):
    """Host key đã tin cậy của từng địa chỉ (trust on first use). Khoá đổi -> từ chối kết nối cho tới khi
    quản trị viên xoá bản ghi này (sau khi xác minh máy được cài lại / đổi khoá hợp lệ)."""
    address = models.CharField('address', max_length=255)
    port = models.PositiveIntegerField('port', default=22)
    key_type = models.CharField('key type', max_length=50)
    fingerprint = models.CharField('fingerprint (SHA256)', max_length=100)
    public_key = models.TextField('public key')
    last_seen = models.DateTimeField('last seen', null=True, blank=True, editable=False)
    mismatch = models.CharField('rejected key (SHA256)', max_length=100, blank=True, editable=False,
                                help_text='Khoá khác đã bị từ chối gần nhất')
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('address', 'port')
        unique_together = (('address', 'port'),)
        verbose_name = 'SSH host key'
        verbose_name_plural = 'SSH host keys'

    def __str__(self):
        return f'{self.address}:{self.port}'

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:sshhostkey', args=[self.pk])


class MonitorProfile(NetBoxModel):
    """Hồ sơ giám sát = quy tắc ánh xạ đối tượng NetBox -> cách giám sát (giống Discovery rule / Autoregistration
    của Zabbix). Hồ sơ khớp đầu tiên (theo thứ tự ưu tiên) quyết định phương thức, địa chỉ, credential, template."""
    METHODS = (('auto', 'Auto (SNMP, fallback to TCP)'), ('ssh', 'SSH (agentless, port 22 only)'), ('snmp', 'SNMP'),
               ('tcp', 'TCP port check'), ('icmp', 'ICMP ping only'), ('docker', 'Docker API (container)'))
    KINDS = (('any', 'Device and VM'), ('device', 'Device only'), ('vm', 'Virtual machine only'))
    ADDRESS = (('primary_ip4', 'Primary IPv4'), ('oob_ip', 'OOB IP (iLO / iDRAC / IPMI)'), ('name', 'Name (DNS)'))

    name = models.CharField('name', max_length=100, unique=True)
    description = models.CharField('description', max_length=200, blank=True)
    enabled = models.BooleanField('enabled', default=True)
    weight = models.PositiveSmallIntegerField('weight', default=100,
                                              help_text='Số nhỏ được xét trước; đối tượng dùng hồ sơ khớp đầu tiên')
    auto_enroll = models.BooleanField(
        'auto-enroll', default=False,
        help_text='Bật: mọi đối tượng khớp đều được giám sát, không cần tag "monitor". '
                  'Tắt: chỉ áp cấu hình cho đối tượng đã gắn tag "monitor".')
    # --- điều kiện khớp (bỏ trống = không lọc; các điều kiện khác nhau phải cùng đúng)
    object_kind = models.CharField('object type', max_length=6, choices=KINDS, default='any')
    sites = models.ManyToManyField('dcim.Site', blank=True, related_name='+', verbose_name='site')
    roles = models.ManyToManyField('dcim.DeviceRole', blank=True, related_name='+', verbose_name='role')
    platforms = models.ManyToManyField('dcim.Platform', blank=True, related_name='+', verbose_name='platform')
    device_types = models.ManyToManyField('dcim.DeviceType', blank=True, related_name='+',
                                          verbose_name='device type')
    clusters = models.ManyToManyField('virtualization.Cluster', blank=True, related_name='+',
                                      verbose_name='cluster')
    match_tags = models.ManyToManyField('extras.Tag', blank=True, related_name='+', verbose_name='tags',
                                        help_text='Đối tượng có ít nhất một tag trong danh sách')
    active_only = models.BooleanField('active objects only', default=True)
    # --- cách giám sát
    method = models.CharField('method', max_length=6, choices=METHODS, default='auto')
    address_source = models.CharField('address source', max_length=12, choices=ADDRESS, default='primary_ip4')
    tcp_ports = models.CharField('TCP ports', max_length=100, blank=True, help_text='vd. 22,443 (mặc định 22)')
    credential = models.ForeignKey(SnmpCredential, on_delete=models.SET_NULL, null=True, blank=True,
                                   related_name='profiles', verbose_name='SNMP credential')
    ssh_credential = models.ForeignKey(SshCredential, on_delete=models.SET_NULL, null=True, blank=True,
                                       related_name='profiles', verbose_name='SSH credential')
    templates = models.ManyToManyField(MonitorTemplate, blank=True, related_name='profiles',
                                       verbose_name='additional templates')
    zabbix_sync = models.BooleanField('sync to Zabbix', default=False,
                                      help_text='Như gắn tag "zabbix": script "Zabbix: đồng bộ host" sẽ tạo host')
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('weight', 'name')
        verbose_name = 'monitoring profile'
        verbose_name_plural = 'monitoring profiles'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:monitorprofile', args=[self.pk])


class WebCheck(NetBoxModel):
    """Kiểm tra một URL (giống Web scenario của Zabbix): mã HTTP, nội dung, thời gian phản hồi, hạn chứng chỉ SSL."""
    name = models.CharField('name', max_length=100, unique=True)
    url = models.CharField('URL', max_length=500)
    method = models.CharField('method', max_length=6, choices=(('GET', 'GET'), ('HEAD', 'HEAD')), default='GET')
    expected_codes = models.CharField('expected status codes', max_length=50, default='200-399',
                                      help_text='vd. 200 hoặc 200,301 hoặc 200-399')
    match_text = models.CharField('required string', max_length=200, blank=True,
                                  help_text='Chuỗi phải xuất hiện trong trang (bỏ trống = không kiểm tra)')
    timeout = models.PositiveSmallIntegerField('timeout (s)', default=10)
    verify_ssl = models.BooleanField('verify SSL', default=True)
    follow_redirects = models.BooleanField('follow redirects', default=True)
    enabled = models.BooleanField('enabled', default=True)
    device = models.ForeignKey('dcim.Device', on_delete=models.SET_NULL, null=True, blank=True,
                               related_name='monitor_web_checks',
                               help_text='Máy chủ chạy dịch vụ (dùng cho bảo trì / contact nhận cảnh báo)')
    virtual_machine = models.ForeignKey('virtualization.VirtualMachine', on_delete=models.SET_NULL, null=True,
                                        blank=True, related_name='monitor_web_checks')
    description = models.CharField('description', max_length=200, blank=True)
    comments = models.TextField('comments', blank=True)
    # kết quả lần kiểm tra cuối (cập nhật bằng QuerySet.update, không changelog)
    status = models.CharField('status', max_length=10, default='unknown', editable=False)
    last_code = models.PositiveSmallIntegerField('HTTP status', null=True, blank=True, editable=False)
    last_time = models.FloatField('response time (ms)', null=True, blank=True, editable=False)
    cert_expiry = models.DateTimeField('certificate expiry', null=True, blank=True, editable=False)
    last_checked = models.DateTimeField('last checked', null=True, blank=True, editable=False)
    last_error = models.CharField('last error', max_length=300, blank=True, editable=False)

    class Meta:
        ordering = ('name',)
        verbose_name = 'web check'
        verbose_name_plural = 'web checks'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:webcheck', args=[self.pk])

    @property
    def host(self):
        return self.device or self.virtual_machine

    @property
    def status_label(self):
        return {'ok': '🟢 OK', 'warning': '🟡 Warning', 'down': '🔴 Down'}.get(self.status, '⚪ Unknown')

    @property
    def cert_days(self):
        if not self.cert_expiry:
            return None
        return (self.cert_expiry - timezone.now()).days


class Problem(NetBoxModel):
    trigger = models.ForeignKey(Trigger, on_delete=models.SET_NULL, null=True, blank=True, related_name='problems')
    object_type = models.ForeignKey(ContentType, on_delete=models.CASCADE, related_name='+')
    object_id = models.PositiveBigIntegerField()
    object = GenericForeignKey('object_type', 'object_id')
    object_repr = models.CharField('host', max_length=200)
    item_key = models.CharField('item key', max_length=150)
    name = models.CharField('problem', max_length=300)
    severity = models.CharField('severity', max_length=10, choices=SeverityChoices)
    value = models.FloatField('trigger value', null=True, blank=True)
    last_value = models.FloatField('last value', null=True, blank=True)
    opdata = models.CharField('operational data', max_length=300, blank=True)
    started = models.DateTimeField('start', db_index=True)
    resolved = models.DateTimeField('resolved', null=True, blank=True, db_index=True)
    acknowledged = models.BooleanField('acknowledged', default=False)
    ack_user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                                 related_name='+', verbose_name='acknowledged by')
    ack_time = models.DateTimeField('acknowledged at', null=True, blank=True)
    ack_comment = models.TextField('acknowledge message', blank=True)
    in_maintenance = models.BooleanField('in maintenance', default=False)
    notified_at = models.DateTimeField('last notified', null=True, blank=True)

    class Meta:
        ordering = ('-started',)
        verbose_name = 'problem'
        verbose_name_plural = 'problems'
        indexes = [models.Index(fields=('object_type', 'object_id', 'resolved'))]

    def __str__(self):
        return f'{self.object_repr}: {self.name}'

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:problem', args=[self.pk])

    def get_severity_color(self):
        return SeverityChoices.colors.get(self.severity)

    @property
    def level(self):
        return SEVERITY_LEVEL.get(self.severity, 0)

    @property
    def is_active(self):
        return self.resolved is None

    @property
    def status_label(self):
        return 'Active' if self.is_active else 'Resolved'

    @property
    def duration(self):
        return (self.resolved or timezone.now()) - self.started

    @property
    def duration_display(self):
        secs = int(self.duration.total_seconds())
        d, rem = divmod(secs, 86400)
        h, rem = divmod(rem, 3600)
        m, s = divmod(rem, 60)
        if d:
            return f'{d}d {h}h {m}m'
        if h:
            return f'{h}h {m}m'
        return f'{m}m {s}s'

    @property
    def item(self):
        return Item.objects.filter(object_type=self.object_type, object_id=self.object_id, key=self.item_key).first()


class Item(models.Model):
    """Giá trị đo mới nhất của một host (không dùng changelog: cập nhật mỗi phút)."""
    object_type = models.ForeignKey(ContentType, on_delete=models.CASCADE, related_name='+')
    object_id = models.PositiveBigIntegerField()
    object = GenericForeignKey('object_type', 'object_id')
    key = models.CharField(max_length=150)
    name = models.CharField(max_length=200)
    units = models.CharField(max_length=20, blank=True)
    last_value = models.FloatField(null=True, blank=True)
    prev_value = models.FloatField(null=True, blank=True)
    last_raw = models.FloatField(null=True, blank=True)       # bộ đếm thô (counter) để tính tốc độ
    last_clock = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ('object_type', 'object_id', 'key')
        unique_together = (('object_type', 'object_id', 'key'),)
        verbose_name = 'item'

    def __str__(self):
        return f'{self.object}: {self.name}'

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:item', args=[self.pk])


class History(models.Model):
    item = models.ForeignKey(Item, on_delete=models.CASCADE, related_name='history')
    clock = models.DateTimeField()
    value = models.FloatField()

    class Meta:
        indexes = [models.Index(fields=('item', 'clock')), models.Index(fields=('clock',))]
        verbose_name = 'history'
        verbose_name_plural = 'history'


class Trend(models.Model):
    """Tổng hợp theo giờ (min / avg / max) để giữ được lâu."""
    item = models.ForeignKey(Item, on_delete=models.CASCADE, related_name='trends')
    clock = models.DateTimeField()
    value_min = models.FloatField()
    value_max = models.FloatField()
    value_sum = models.FloatField()
    num = models.PositiveIntegerField(default=0)

    class Meta:
        unique_together = (('item', 'clock'),)
        indexes = [models.Index(fields=('clock',))]
        verbose_name = 'trend'

    @property
    def value_avg(self):
        return self.value_sum / self.num if self.num else None


class TagJob(NetBoxModel):
    """Tag công việc: gắn tag vào Device / VM là tự làm việc tương ứng, gỡ tag là thôi.

      monitor     : đưa lên bảng Monitor, giám sát bằng phương thức / credential / template khai ở đây
                    (bỏ trống phương thức = theo Hồ sơ giám sát khớp, không có thì mặc định)
      inventory   : định kỳ SSH vào máy, cập nhật NetBox: OS (platform), vCPU / RAM / disk, interface + MAC + IP,
                    serial / model (nếu đọc được). Có changelog (user healthcheck).
      maintenance : chế độ bảo trì: vẫn thu số liệu nhưng không gửi cảnh báo (hoặc không tạo problem)
    HealthCheck (mỗi phút) thực hiện mọi tag job; không cần chạy script riêng.
    """
    JOB_TYPES = (('monitor', 'Monitor (add to monitoring)'), ('inventory', 'Inventory via SSH (update NetBox)'),
                 ('maintenance', 'Maintenance (silence alerts)'))
    KINDS = (('any', 'Device and VM'), ('device', 'Device only'), ('vm', 'Virtual machine only'))
    METHODS = (('', 'From matching profile / default'),) + tuple(MonitorProfile.METHODS)

    tag = models.OneToOneField('extras.Tag', on_delete=models.CASCADE, related_name='monitor_job',
                               verbose_name='tag')
    job_type = models.CharField('job', max_length=12, choices=JOB_TYPES, default='monitor')
    enabled = models.BooleanField('enabled', default=True)
    object_kind = models.CharField('applies to', max_length=6, choices=KINDS, default='any')
    description = models.CharField('description', max_length=200, blank=True)
    # --- monitor
    method = models.CharField('method', max_length=6, choices=METHODS, blank=True, default='')
    address_source = models.CharField('address source', max_length=12, choices=MonitorProfile.ADDRESS, blank=True,
                                      default='', help_text='Bỏ trống = theo hồ sơ / Primary IPv4')
    tcp_ports = models.CharField('TCP ports', max_length=100, blank=True, help_text='vd. 22,443 (phương thức tcp)')
    snmp_credential = models.ForeignKey(SnmpCredential, on_delete=models.SET_NULL, null=True, blank=True,
                                        related_name='tag_jobs', verbose_name='SNMP credential')
    templates = models.ManyToManyField(MonitorTemplate, blank=True, related_name='tag_jobs',
                                       verbose_name='additional templates')
    # --- monitor (ssh) + inventory
    ssh_credential = models.ForeignKey(SshCredential, on_delete=models.SET_NULL, null=True, blank=True,
                                       related_name='tag_jobs', verbose_name='SSH credential')
    # --- inventory
    interval = models.PositiveIntegerField('inventory interval (min)', default=60,
                                           help_text='Bao lâu SSH vào thu thập lại một lần')
    update_platform = models.BooleanField('update platform (OS)', default=True,
                                          help_text='Chỉ gán Platform đã có trong NetBox, không tự tạo')
    update_resources = models.BooleanField('update vCPU / memory / disk (VM)', default=True)
    update_interfaces = models.BooleanField('create missing interfaces + MAC', default=True)
    update_ips = models.BooleanField('create / assign IP addresses', default=True)
    update_serial = models.BooleanField('update serial number (Device, if readable)', default=True)
    # --- maintenance
    maintenance_mode = models.CharField('maintenance mode', max_length=10, choices=MaintenanceModeChoices,
                                        default=MaintenanceModeChoices.NO_ALERT)
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('job_type', 'tag__name')
        verbose_name = 'tag job'
        verbose_name_plural = 'tag jobs'

    def __str__(self):
        return f'{self.tag} → {self.get_job_type_display()}'

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:tagjob', args=[self.pk])

    # Màu / icon / mô tả từng loại job (dùng chung cho bảng, trang chi tiết, form) — màu theo bảng màu NetBox,
    # trùng tông với tag mẫu: monitor xanh lá, inventory chàm, maintenance cam.
    JOB_INFO = {
        'monitor': {
            'color': 'green', 'icon': 'mdi-monitor-eye',
            'summary': 'Đưa máy lên bảng Monitor: thu số liệu mỗi phút, sinh problem và gửi cảnh báo theo template.',
            'details': ['Kiểm tra kết nối (ping / TCP / SNMP / SSH / Docker) mỗi phút trong HealthCheck.',
                        'Ghi Item, History, Trend; trigger của template sinh Problem, Action gửi Email / Telegram / Webhook.',
                        'Phương thức để trống = theo Hồ sơ giám sát khớp đầu tiên, không có thì mặc định TCP 22.'],
        },
        'inventory': {
            'color': 'indigo', 'icon': 'mdi-clipboard-list-outline',
            'summary': 'Định kỳ đăng nhập SSH vào máy và cập nhật thông tin phần cứng / phần mềm vào NetBox.',
            'details': ['Cập nhật Platform (OS), vCPU / RAM / disk của VM, serial number của Device.',
                        'Tạo interface còn thiếu kèm MAC, tạo / gán IP address.',
                        'Mọi thay đổi có changelog (user healthcheck); tối đa 50 máy mỗi lượt.'],
        },
        'maintenance': {
            'color': 'orange', 'icon': 'mdi-wrench-clock',
            'summary': 'Chế độ bảo trì: im cảnh báo của máy cho đến khi gỡ tag.',
            'details': ['With problems, no notifications: vẫn ghi problem nhưng không gửi thông báo.',
                        'No problems (silent): không tạo problem.',
                        'Số liệu vẫn được thu thập nếu máy đang được giám sát.'],
        },
    }

    def get_job_type_color(self):
        return self.JOB_INFO.get(self.job_type, {}).get('color')

    @property
    def job_info(self):
        return self.JOB_INFO.get(self.job_type, {})

    @property
    def settings_summary(self):
        """Tóm tắt cấu hình chính của job (chỉ những gì áp dụng cho loại job này)."""
        if self.job_type == 'monitor':
            parts = [self.get_method_display() if self.method else 'Method from profile']
            if self.method == 'tcp' and self.tcp_ports:
                parts.append(f'ports {self.tcp_ports}')
            cred = self.ssh_credential if self.method == 'ssh' else self.snmp_credential
            if cred:
                parts.append(str(cred))
            return ' · '.join(parts)
        if self.job_type == 'inventory':
            return ' · '.join(filter(None, [f'every {self.interval} min', str(self.ssh_credential or '')]))
        return self.get_maintenance_mode_display()

    def applies_to(self, obj):
        from dcim.models import Device
        is_dev = isinstance(obj, Device)
        return self.object_kind == 'any' or (self.object_kind == 'device') == is_dev

    def clean(self):
        super().clean()
        if self.job_type == 'inventory' and not self.ssh_credential_id:
            raise ValidationError({'ssh_credential': 'Inventory needs an SSH credential.'})
        if self.job_type == 'monitor' and self.method == 'ssh' and not self.ssh_credential_id:
            raise ValidationError({'ssh_credential': 'SSH monitoring needs an SSH credential.'})
        if self.job_type == 'inventory' and self.interval < 5:
            raise ValidationError({'interval': 'Minimum 5 minutes.'})


# =====================================================================================================
#  Sơ đồ mạng nhập từ file (draw.io, Visio, CSV...) -> Device / Interface / Cable của một Site
# =====================================================================================================
class NetworkMap(NetBoxModel):
    """Một sơ đồ mạng gắn với đúng một Site. Mỗi lần nhập / cập nhật / rollback = một NetworkMapRevision.
    Xoá map KHÔNG xoá Device / Cable đã tạo (chỉ bỏ theo dõi)."""
    name = models.CharField('name', max_length=100, unique=True)
    site = models.OneToOneField('dcim.Site', on_delete=models.CASCADE, related_name='network_map',
                                verbose_name='site')
    description = models.CharField('description', max_length=200, blank=True)
    current_revision = models.ForeignKey('NetworkMapRevision', on_delete=models.SET_NULL, null=True, blank=True,
                                         related_name='+', editable=False, verbose_name='current revision')
    layout = models.JSONField('layout', default=dict, blank=True, editable=False)
    comments = models.TextField('comments', blank=True)

    class Meta:
        ordering = ('name',)
        verbose_name = 'network map'
        verbose_name_plural = 'network maps'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:networkmap', args=[self.pk])


class NetworkMapRevision(NetBoxModel):
    """Một phiên bản của sơ đồ: file gốc + topology đã đọc + kết quả áp dụng vào NetBox.
    status pending = vừa tải lên, chờ xác nhận (chỉ người tải lên thấy / xác nhận được)."""
    STATUS = (('pending', 'Pending confirmation'), ('applied', 'Applied'), ('discarded', 'Discarded'),
              ('failed', 'Failed'))
    KINDS = (('import', 'Initial import'), ('update', 'Update'), ('rollback', 'Rollback'))
    STATUS_COLOR = {'pending': 'yellow', 'applied': 'green', 'discarded': 'secondary', 'failed': 'red'}

    map = models.ForeignKey(NetworkMap, on_delete=models.CASCADE, null=True, blank=True, related_name='revisions',
                            verbose_name='network map')
    number = models.PositiveIntegerField('revision', null=True, blank=True)
    status = models.CharField('status', max_length=10, choices=STATUS, default='pending')
    kind = models.CharField('type', max_length=10, choices=KINDS, default='import')
    rollback_of = models.ForeignKey('self', on_delete=models.SET_NULL, null=True, blank=True, related_name='+',
                                    verbose_name='restores revision')
    file_name = models.CharField('file name', max_length=255, blank=True)
    file_format = models.CharField('format', max_length=50, blank=True)
    file_size = models.PositiveIntegerField('file size', default=0)
    sha256 = models.CharField('SHA-256', max_length=64, blank=True)
    content = models.BinaryField('file content', editable=False)
    fingerprint = models.CharField('topology fingerprint', max_length=64, blank=True, db_index=True)
    topology = models.JSONField('topology', default=dict, editable=False)
    result = models.JSONField('result', default=dict, blank=True, editable=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                             related_name='+', verbose_name='uploaded by')
    comment = models.CharField('comment', max_length=200, blank=True)
    applied = models.DateTimeField('applied', null=True, blank=True)
    # --- chỉ dùng khi đang chờ xác nhận (nhập lần đầu)
    confirm_step = models.PositiveSmallIntegerField(default=0, editable=False)
    target_site = models.ForeignKey('dcim.Site', on_delete=models.SET_NULL, null=True, blank=True, related_name='+',
                                    verbose_name='target site')
    new_site_name = models.CharField('new site', max_length=100, blank=True)
    new_map_name = models.CharField('map name', max_length=100, blank=True)

    class Meta:
        ordering = ('-created',)
        verbose_name = 'network map revision'
        verbose_name_plural = 'network map revisions'

    def __str__(self):
        if self.number:
            return f'{self.map} · #{self.number}'
        return f'Upload {self.file_name or self.pk} ({self.get_status_display()})'

    def get_absolute_url(self):
        if self.status == 'pending':
            return reverse('plugins:netbox_monitor:networkmap_pending', args=[self.pk])
        return reverse('plugins:netbox_monitor:networkmaprevision', args=[self.pk])

    def get_status_color(self):
        return self.STATUS_COLOR.get(self.status)

    def serialize_object(self, *args, **kwargs):
        """Changelog không chứa nội dung file / topology (có thể tới 10 MB): chỉ metadata."""
        exclude = list(kwargs.pop('exclude', None) or []) + ['content', 'topology', 'result']
        return super().serialize_object(*args, exclude=exclude, **kwargs)

    @property
    def is_current(self):
        return bool(self.map_id) and self.map.current_revision_id == self.pk

    @property
    def node_count(self):
        return len((self.topology or {}).get('nodes') or [])

    @property
    def link_count(self):
        return len((self.topology or {}).get('links') or [])


class NetworkMapObject(models.Model):
    """Đối tượng NetBox do map TẠO RA (Device / Interface / Cable). Chỉ những đối tượng này mới bị xoá khi
    cập nhật / rollback bỏ chúng khỏi sơ đồ; đối tượng có sẵn trước đó không bao giờ bị xoá."""
    map = models.ForeignKey(NetworkMap, on_delete=models.CASCADE, related_name='owned_objects')
    object_type = models.ForeignKey(ContentType, on_delete=models.CASCADE, related_name='+')
    object_id = models.PositiveBigIntegerField()
    object = GenericForeignKey('object_type', 'object_id')
    key = models.CharField(max_length=200, blank=True)

    class Meta:
        unique_together = (('object_type', 'object_id'),)
        verbose_name = 'network map object'


# =====================================================================================================
#  Inventory sync: điều khiển inventory collector (10-collector) từ giao diện NetBox
#  NetBox KHÔNG gọi tới vCenter / BMC: collector (container riêng) hỏi NetBox mỗi ~30 s xem có lần chạy
#  nào đang chờ, tự thu thập (chỉ đọc) rồi gửi kết quả về. Mật khẩu KHÔNG lưu ở đây: chỉ lưu TÊN secret,
#  giá trị nằm trong 10-collector/secrets/<tên viết thường> trên máy chạy collector.
# =====================================================================================================
SECRET_NAME = RegexValidator(r'^[A-Za-z][A-Za-z0-9_]{0,63}$',
                             'Chỉ chữ, số, dấu _ (vd BMC_PASSWORD). Đây là TÊN secret, không phải mật khẩu.')

# loại thay đổi -> (nhãn, mô tả) ; khớp POLICY_KEYS của collector
INVENTORY_POLICY = {
    'manufacturer_create': ('New manufacturer', 'auto'),
    'device_create': ('New device (server / chassis)', 'review'),
    'device_update': ('Device update (last seen, OOB IP, host cluster)', 'auto'),
    'inventory': ('Inventory items (CPU / disk / PSU)', 'auto'),
    'interface': ('Interfaces, MAC, LLDP uplink', 'auto'),
    'ip': ('IP addresses', 'auto'),
    'cluster_create': ('New cluster', 'review'),
    'vlan': ('VLANs', 'auto'),
    'vm_create': ('New VM', 'auto'),
    'vm_update': ('VM update (vMotion, vCPU, RAM, power)', 'auto'),
    'vm_disk': ('VM virtual disks', 'auto'),
    'bay_assign': ('Blade into chassis bay', 'review'),
    'cable': ('Cable from LLDP (switch must exist)', 'off'),
    'stale': ('Tag stale (never delete)', 'auto'),
}
POLICY_CHOICES = (('auto', 'Apply automatically'), ('review', 'Needs approval'), ('off', 'Off'))


class InventorySource(NetBoxModel):
    KINDS = (
        ('vcenter', 'VMware vCenter / ESXi'),
        ('proxmox', 'Proxmox VE'),
        ('redfish', 'Server BMC (iDRAC / iLO / XCC – Redfish)'),
        ('chassis_redfish', 'Blade chassis (Dell OME-M / Lenovo CMM – Redfish)'),
        ('chassis_oneview', 'HPE OneView (Synergy / c7000)'),
    )
    KIND_ICON = {'vcenter': 'mdi-vmware', 'proxmox': 'mdi-server-network', 'redfish': 'mdi-server',
                 'chassis_redfish': 'mdi-view-grid', 'chassis_oneview': 'mdi-view-grid-outline'}
    STATUS_COLOR = {'ok': 'green', 'failed': 'red', 'auth': 'red', '': 'secondary'}

    name = models.CharField('name', max_length=100, unique=True)
    kind = models.CharField('type', max_length=30, choices=KINDS)
    address = models.CharField('address / URL', max_length=255,
                               help_text='IP, tên máy hoặc URL, vd 10.10.0.11 hoặc https://vc01.example.local')
    port = models.PositiveIntegerField('port', null=True, blank=True, help_text='Để trống = mặc định (443 / 8006)')
    verify_tls = models.BooleanField('verify TLS certificate', default=True,
                                     help_text='Tắt khi BMC dùng chứng chỉ tự ký')
    enabled = models.BooleanField('enabled', default=True)
    username = models.CharField('username', max_length=100, blank=True,
                                help_text='Tài khoản CHỈ ĐỌC (vCenter Read-only, BMC ReadOnly). Proxmox: để trống')
    token_id = models.CharField('API token ID', max_length=200, blank=True,
                                help_text='Proxmox: vd sync@pve!collector (role PVEAuditor)')
    password_secret = models.CharField('secret name', max_length=64, validators=[SECRET_NAME],
                                       help_text='TÊN secret chứa mật khẩu / token secret, vd BMC_PASSWORD. Giá trị '
                                                 'đặt trong file 10-collector/secrets/bmc_password trên máy chạy collector')
    site = models.ForeignKey('dcim.Site', on_delete=models.SET_NULL, null=True, blank=True, related_name='+',
                             verbose_name='site for new objects',
                             help_text='Site gán cho thiết bị / cluster MỚI phát hiện từ nguồn này (để trống = mặc định)')
    delay = models.FloatField('delay between requests (s)', default=0.5,
                              help_text='Giãn cách giữa 2 request tới cùng máy (BMC yếu)')
    timeout = models.PositiveSmallIntegerField('timeout (s)', default=20)
    guest_agent = models.BooleanField('ask QEMU guest agent for IPs', default=False,
                                      help_text='Proxmox: có chạm vào guest -> mặc định TẮT')
    domain = models.CharField('login domain', max_length=100, blank=True, help_text='OneView: authLoginDomain')
    description = models.CharField('description', max_length=200, blank=True)
    comments = models.TextField('comments', blank=True)
    # --- collector ghi (không sửa tay)
    last_status = models.CharField('last status', max_length=10, blank=True, editable=False)
    last_message = models.CharField('last message', max_length=500, blank=True, editable=False)
    last_run_at = models.DateTimeField('last collected', null=True, blank=True, editable=False)
    last_counts = models.JSONField('last counts', default=dict, blank=True, editable=False)

    class Meta:
        ordering = ('kind', 'name')
        verbose_name = 'inventory source'
        verbose_name_plural = 'inventory sources'

    def __str__(self):
        return self.name

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:inventorysource', args=[self.pk])

    def get_last_status_color(self):
        return self.STATUS_COLOR.get(self.last_status, 'secondary')

    @property
    def last_status_label(self):
        return {'ok': 'OK', 'failed': 'Failed', 'auth': 'Auth error', '': 'Never run'}.get(self.last_status,
                                                                                         self.last_status)

    @property
    def icon(self):
        return self.KIND_ICON.get(self.kind, 'mdi-server')

    @property
    def secret_file(self):
        return f'10-collector/secrets/{self.password_secret.lower()}' if self.password_secret else ''

    @property
    def counts_summary(self):
        c = self.last_counts or {}
        parts = [f'{c[k]} {label}' for k, label in (('servers', 'servers'), ('chassis', 'chassis'),
                                                    ('hosts', 'hosts'), ('vms', 'VMs')) if c.get(k)]
        return ', '.join(parts) or '—'

    def clean(self):
        super().clean()
        if self.kind == 'proxmox':
            if not self.token_id:
                raise ValidationError({'token_id': 'Proxmox needs an API token ID (user@realm!tokenname).'})
        elif not self.username:
            raise ValidationError({'username': 'Username of a read-only account is required.'})


class InventorySettings(NetBoxModel):
    """Một dòng duy nhất (pk=1): cấu hình chung + lịch chạy + chính sách duyệt."""
    SCHEDULES = (('off', 'Off (manual only)'), ('dry_run', 'Dry-run (report only)'),
                 ('apply', 'Apply (write to NetBox)'))
    INTERVALS = ((1, 'Every hour'), (6, 'Every 6 hours'), (12, 'Every 12 hours'), (24, 'Daily'))

    allow_apply = models.BooleanField(
        'allow writing to NetBox', default=False,
        help_text='Khoá an toàn: TẮT = chỉ được chạy dry-run (xem trước). Bật sau khi đã xem vài báo cáo dry-run')
    schedule = models.CharField('scheduled run', max_length=10, choices=SCHEDULES, default='off')
    schedule_interval = models.PositiveSmallIntegerField('interval', choices=INTERVALS, default=24)
    schedule_hour = models.PositiveSmallIntegerField('daily at hour', default=2,
                                                     help_text='Giờ chạy (0–23) khi interval = Daily')
    stale_after = models.PositiveSmallIntegerField('tag stale after N misses', default=3,
                                                   help_text='Không thấy ở nguồn N lần liên tiếp -> gắn tag stale. '
                                                             'Không bao giờ xoá')
    exclude = models.TextField('exclude patterns', blank=True, default='^vCLS-',
                               help_text='Mỗi dòng một regex (không phân biệt hoa thường) so với tên / serial / IP / UUID')
    default_site = models.ForeignKey('dcim.Site', on_delete=models.SET_NULL, null=True, blank=True, related_name='+',
                                     verbose_name='default site',
                                     help_text='Site cho thiết bị / cluster MỚI (người sửa lại sau; đối tượng có sẵn '
                                               'không bị đổi site)')
    server_role = models.ForeignKey('dcim.DeviceRole', on_delete=models.SET_NULL, null=True, blank=True,
                                    related_name='+', verbose_name='server role')
    chassis_role = models.ForeignKey('dcim.DeviceRole', on_delete=models.SET_NULL, null=True, blank=True,
                                     related_name='+', verbose_name='blade chassis role')
    vm_role = models.ForeignKey('dcim.DeviceRole', on_delete=models.SET_NULL, null=True, blank=True,
                                related_name='+', verbose_name='VM role')
    tenant = models.ForeignKey('tenancy.Tenant', on_delete=models.SET_NULL, null=True, blank=True, related_name='+',
                               verbose_name='tenant for new objects')
    policy = models.JSONField('change policy', default=dict, blank=True)
    # --- collector ghi
    heartbeat = models.DateTimeField('collector last seen', null=True, blank=True, editable=False)
    collector_version = models.CharField('collector version', max_length=50, blank=True, editable=False)
    last_scheduled = models.DateTimeField('last scheduled run', null=True, blank=True, editable=False)

    class Meta:
        verbose_name = 'inventory settings'
        verbose_name_plural = 'inventory settings'

    def __str__(self):
        return 'Inventory sync settings'

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:inventory_settings')

    @classmethod
    def load(cls):
        obj = cls.objects.filter(pk=1).first()
        if obj is None:
            obj = cls(pk=1)
            obj.save()
        return obj

    def effective_policy(self):
        return {k: (self.policy or {}).get(k, default) for k, (_, default) in INVENTORY_POLICY.items()}

    @property
    def collector_online(self):
        from datetime import timedelta
        return bool(self.heartbeat) and timezone.now() - self.heartbeat < timedelta(minutes=3)

    def clean(self):
        super().clean()
        if self.schedule_hour > 23:
            raise ValidationError({'schedule_hour': '0–23'})
        if self.schedule == 'apply' and not self.allow_apply:
            raise ValidationError({'schedule': 'Scheduled apply needs "Allow writing to NetBox".'})
        import re as _re
        for line in (self.exclude or '').splitlines():
            if line.strip():
                try:
                    _re.compile(line.strip())
                except _re.error as exc:
                    raise ValidationError({'exclude': f'Invalid regex "{line.strip()}": {exc}'})


class InventoryRun(NetBoxModel):
    MODES = (('dry_run', 'Dry-run'), ('apply', 'Apply'), ('test', 'Connection test'))
    STATUS = (('queued', 'Queued'), ('running', 'Running'), ('done', 'Completed'), ('failed', 'Completed with errors'),
              ('aborted', 'Aborted'))
    STATUS_COLOR = {'queued': 'secondary', 'running': 'blue', 'done': 'green', 'failed': 'orange', 'aborted': 'red'}
    MODE_COLOR = {'dry_run': 'cyan', 'apply': 'purple', 'test': 'secondary'}
    TRIGGERS = (('manual', 'Manual'), ('schedule', 'Scheduled'))

    mode = models.CharField('mode', max_length=10, choices=MODES, default='dry_run')
    status = models.CharField('status', max_length=10, choices=STATUS, default='queued')
    trigger = models.CharField('trigger', max_length=10, choices=TRIGGERS, default='manual')
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                                     related_name='+', verbose_name='requested by')
    sources = models.ManyToManyField(InventorySource, blank=True, related_name='runs',
                                     verbose_name='sources (empty = all enabled)')
    started = models.DateTimeField('started', null=True, blank=True)
    finished = models.DateTimeField('finished', null=True, blank=True)
    counts = models.JSONField('counts', default=dict, blank=True)
    source_results = models.JSONField('source results', default=dict, blank=True)
    touched = models.PositiveIntegerField('last-seen only', default=0)
    writes = models.PositiveIntegerField('NetBox writes', default=0)
    message = models.CharField('message', max_length=500, blank=True)
    report = models.TextField('report', blank=True)
    log = models.TextField('log', blank=True)

    class Meta:
        ordering = ('-created',)
        verbose_name = 'inventory run'
        verbose_name_plural = 'inventory runs'

    def __str__(self):
        return f'Run #{self.pk} ({self.get_mode_display()})'

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:inventoryrun', args=[self.pk])

    def get_status_color(self):
        return self.STATUS_COLOR.get(self.status)

    def get_mode_color(self):
        return self.MODE_COLOR.get(self.mode)

    def serialize_object(self, *args, **kwargs):
        exclude = list(kwargs.pop('exclude', None) or []) + ['report', 'log', 'source_results']
        return super().serialize_object(*args, exclude=exclude, **kwargs)

    @property
    def duration(self):
        if self.started and self.finished:
            s = int((self.finished - self.started).total_seconds())
            return f'{s // 60}m {s % 60}s' if s >= 60 else f'{s}s'
        return ''

    @property
    def counts_summary(self):
        c = self.counts or {}
        order = (('applied', 'applied'), ('planned', 'planned'), ('pending', 'pending'), ('info', 'to check'),
                 ('failed', 'failed'))
        return ', '.join(f'{c[k]} {label}' for k, label in order if c.get(k)) or '—'

    @property
    def sources_label(self):
        names = [s.name for s in self.sources.all()]
        return ', '.join(names) if names else 'All enabled sources'


class InventoryChange(models.Model):
    """Một thay đổi collector đề xuất / đã làm trong một lần chạy (không có changelog riêng)."""
    STATUS = (('applied', 'Applied'), ('planned', 'Planned (dry-run)'), ('pending', 'Needs approval'),
              ('info', 'Needs attention'), ('rejected', 'Rejected'), ('skipped', 'Off by policy'),
              ('failed', 'Failed'))
    STATUS_COLOR = {'applied': 'green', 'planned': 'cyan', 'pending': 'yellow', 'info': 'orange',
                    'rejected': 'secondary', 'skipped': 'secondary', 'failed': 'red'}

    run = models.ForeignKey(InventoryRun, on_delete=models.CASCADE, related_name='changes')
    change_id = models.CharField(max_length=40)
    kind = models.CharField('type', max_length=30)
    action = models.CharField(max_length=10)
    object_type = models.CharField('object', max_length=60)
    key = models.CharField(max_length=200)
    summary = models.CharField(max_length=1000)
    status = models.CharField(max_length=10, choices=STATUS)
    error = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ('run', 'pk')
        indexes = [models.Index(fields=('status', 'kind', 'key'))]
        verbose_name = 'inventory change'
        verbose_name_plural = 'inventory changes'

    def __str__(self):
        return self.summary[:80]

    def get_status_color(self):
        return self.STATUS_COLOR.get(self.status)

    @property
    def kind_label(self):
        return INVENTORY_POLICY.get(self.kind, (self.kind,))[0]


class InventoryDecision(models.Model):
    """Người duyệt / từ chối một thay đổi (theo kind + key: áp dụng cho các lần chạy sau)."""
    DECISIONS = (('approved', 'Approved'), ('rejected', 'Rejected'))
    kind = models.CharField(max_length=30)
    key = models.CharField(max_length=200)
    decision = models.CharField(max_length=10, choices=DECISIONS)
    summary = models.CharField(max_length=1000, blank=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                             related_name='+')
    created = models.DateTimeField(auto_now_add=True)
    consumed_run = models.ForeignKey(InventoryRun, on_delete=models.SET_NULL, null=True, blank=True,
                                     related_name='+', verbose_name='applied in run')

    class Meta:
        ordering = ('-created',)
        unique_together = (('kind', 'key'),)
        verbose_name = 'inventory decision'
        verbose_name_plural = 'inventory decisions'

    def __str__(self):
        return f'{self.get_decision_display()}: {self.summary[:60]}'


class ScanCandidate(models.Model):
    """Máy mới do Scan tìm thấy, CHỜ NGƯỜI DUYỆT trước khi tạo Device/VM (hoặc đã bị đánh dấu "bên ngoài").

    category: ours = có bằng chứng là máy của mình (đăng nhập được bằng SSH key / SNMP v3 của mình, hoặc nằm trong
              IP Range gắn tag "managed"); unknown = có trả lời nhưng không chứng minh được.
    status:   pending = chờ duyệt; external = người dùng đã đánh dấu là hệ thống bên ngoài -> các lần Scan sau bỏ qua
              (nhận ra theo IP hoặc SSH host key, kể cả khi máy đổi IP), không gửi credential tới máy đó.
    Duyệt (Approve) -> tạo Device/VM rồi xoá bản ghi này (changelog của NetBox ghi lại việc tạo).
    """
    CATEGORIES = (('ours', 'Ours (new)'), ('unknown', 'Unknown'))
    STATUSES = (('pending', 'Waiting for review'), ('external', 'External'))
    KINDS = (('device', 'Device'), ('vm', 'Virtual machine'))

    address = models.GenericIPAddressField('address', unique=True)
    prefix = models.ForeignKey('ipam.Prefix', on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    category = models.CharField('category', max_length=10, choices=CATEGORIES, default='unknown')
    reason = models.CharField('reason', max_length=300, blank=True)
    status = models.CharField('status', max_length=10, choices=STATUSES, default='pending')
    name = models.CharField('suggested name', max_length=64, blank=True)
    kind = models.CharField('suggested type', max_length=6, choices=KINDS, default='device')
    cluster = models.ForeignKey('virtualization.Cluster', on_delete=models.SET_NULL, null=True, blank=True,
                                related_name='+')
    site = models.ForeignKey('dcim.Site', on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    info = models.JSONField('scan data', default=dict, blank=True)
    host_key = models.CharField('SSH host key', max_length=100, blank=True)
    first_seen = models.DateTimeField('first seen', auto_now_add=True)
    last_seen = models.DateTimeField('last seen', null=True, blank=True)
    decided_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                                   related_name='+')
    decided = models.DateTimeField('decided', null=True, blank=True)

    class Meta:
        ordering = ('category', 'address')
        verbose_name = 'scan candidate'
        verbose_name_plural = 'scan candidates'

    def __str__(self):
        return f'{self.address} ({self.get_category_display()})'


# =====================================================================================================
#  Clear data: mỗi lần xoá lưu bản sao đầy đủ của mọi đối tượng bị xoá (kể cả xoá dây chuyền) để rollback
# =====================================================================================================
class ClearBatch(models.Model):
    """Một lần Clear (Monitor → Settings → Clear data). payload = bản sao dạng Django serializer của mọi đối
    tượng bị xoá theo đúng thứ tự xoá + các trường bị đặt NULL + giá trị cũ của đối tượng bị signal sửa.
    Rollback ghi lại đúng khoá chính cũ nên mọi liên kết (IP, cable, tag, problem, item...) khớp lại như trước."""
    STATUSES = (('cleared', 'Cleared'), ('restored', 'Restored'))

    created = models.DateTimeField('created', auto_now_add=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                             related_name='+')
    status = models.CharField('status', max_length=10, choices=STATUSES, default='cleared')
    summary = models.JSONField('summary', default=dict, blank=True)
    payload = models.JSONField('snapshot', default=dict, blank=True)
    object_count = models.PositiveIntegerField('objects', default=0)
    restored = models.DateTimeField('restored', null=True, blank=True)
    restored_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                                    related_name='+')
    message = models.TextField('message', blank=True)

    class Meta:
        ordering = ('-created',)
        verbose_name = 'clear batch'
        verbose_name_plural = 'clear batches'

    def __str__(self):
        return f'Clear #{self.pk} ({self.created:%Y-%m-%d %H:%M})'


class ZabbixSettings(models.Model):
    """Kết nối tới Zabbix có sẵn của công ty (một dòng duy nhất pk=1, sửa ở Monitor → Settings → Zabbix).
    Không có Zabbix thì để tắt: mọi phần Zabbix (kéo problem, import, đồng bộ host) đứng yên.
    Token lưu MÃ HOÁ (crypto.encrypt, khoá MON_CRED_KEY), chỉ ghi được, không bao giờ hiện lại."""
    enabled = models.BooleanField('enabled', default=False,
                                  help_text='Tắt = NetBox không gọi Zabbix (không kéo problem, không import)')
    url = models.CharField('API URL', max_length=300, blank=True,
                           help_text='vd http://zabbix.congty.local/api_jsonrpc.php hoặc http://<IP>/zabbix/'
                                     'api_jsonrpc.php (thiếu đuôi api_jsonrpc.php thì tự thêm)')
    web_url = models.CharField('web URL', max_length=300, blank=True,
                               help_text='Link "Open in Zabbix". Để trống = API URL bỏ đuôi /api_jsonrpc.php')
    token = models.TextField('API token', blank=True)              # mã hoá (crypto.encrypt)
    verify_tls = models.BooleanField('verify TLS certificate', default=True,
                                     help_text='Tắt khi Zabbix dùng HTTPS chứng chỉ tự ký')
    timeout = models.PositiveSmallIntegerField('timeout (s)', default=20)
    pull_problems = models.BooleanField('pull problems', default=True,
                                        help_text='HealthCheck mỗi phút kéo problem đang mở của Zabbix thành Problem '
                                                  'trong NetBox; Ack trong NetBox gửi ngược sang Zabbix')
    last_test = models.DateTimeField('last test', null=True, blank=True, editable=False)
    last_version = models.CharField('Zabbix version', max_length=30, blank=True, editable=False)
    last_error = models.TextField('last error', blank=True, editable=False)
    updated = models.DateTimeField('updated', auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
                                   related_name='+', editable=False)

    class Meta:
        verbose_name = 'Zabbix settings'
        verbose_name_plural = 'Zabbix settings'

    def __str__(self):
        return 'Zabbix connection'

    def get_absolute_url(self):
        return reverse('plugins:netbox_monitor:zabbix_settings')

    @classmethod
    def load(cls):
        obj = cls.objects.filter(pk=1).first()
        return obj if obj is not None else cls(pk=1)

    def save(self, *args, **kwargs):
        from .crypto import encrypt
        self.token = encrypt(self.token)
        super().save(*args, **kwargs)

    def get_token(self):
        from .crypto import decrypt
        return decrypt(self.token)
