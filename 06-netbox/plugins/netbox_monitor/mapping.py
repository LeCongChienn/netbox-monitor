"""Ánh xạ đối tượng NetBox -> cấu hình giám sát. MỘT nơi duy nhất quyết định "host này giám sát thế nào",
dùng chung cho HealthCheck, Discovery, Zabbix sync, trang Phủ giám sát và nút Thử kết nối.

Thứ tự ưu tiên (cao -> thấp):
  1. Tag "no-monitor"             -> không bao giờ giám sát
  2. Custom field trên đối tượng  -> mon_method / mon_address / mon_ports / mon_snmp_community (ngoại lệ từng máy)
  3. Tag job loại Monitor         -> tag gắn trên máy (vd. monitor-ssh): phương thức, credential, cổng, template
  4. Hồ sơ giám sát khớp đầu tiên  -> phương thức, nguồn địa chỉ, cổng, SNMP / SSH credential, template, Zabbix
  5. Mặc định                     -> TCP cổng 22 trên Primary IPv4, SNMP v2c community MON_SNMP_COMMUNITY

Đối tượng được giám sát khi: có tag của một Tag job Monitor đang bật (tag "monitor" là một tag job như vậy),
HOẶC khớp hồ sơ bật "tự đưa vào giám sát".
"""
import os
from dataclasses import dataclass, field

from dcim.models import Device
from virtualization.models import VirtualMachine

from .models import MonitorProfile, TagJob

TAG_MONITOR = 'monitor'
TAG_EXCLUDE = 'no-monitor'
TAG_ZABBIX = 'zabbix'
DEFAULT_METHOD = 'tcp'
DEFAULT_PORTS = [22]
DEFAULT_SNMP = {'version': '2c', 'community': os.environ.get('MON_SNMP_COMMUNITY', 'lab-ro'), 'port': 161,
                'timeout': 2, 'retries': 1, 'name': 'Default (MON_SNMP_COMMUNITY)'}
METHOD_LABEL = dict(MonitorProfile.METHODS)


def parse_ports(text):
    ports = []
    for p in str(text or '').replace(';', ',').split(','):
        p = p.strip()
        if p.isdigit() and 0 < int(p) < 65536:
            ports.append(int(p))
    return ports


@dataclass
class HostConfig:
    obj: object
    monitored: bool = False
    source: str = ''                    # 'tag' | 'profile' | ''
    profile: object = None
    method: str = DEFAULT_METHOD
    address: str = ''
    ports: list = field(default_factory=lambda: list(DEFAULT_PORTS))
    snmp: dict = None
    ssh: dict = None                    # spec SSH credential (đã giải mã) hoặc None
    ssh_name: str = ''                  # tên credential (hiển thị, không chứa bí mật)
    tag_job: object = None              # Tag job Monitor đã đưa máy vào giám sát
    zabbix: bool = False
    reason: str = ''                    # lý do chưa giám sát / cảnh báo cấu hình
    state: str = ''                     # monitored | not_enrolled | inactive | no_address | excluded
    origin: dict = field(default_factory=dict)   # mỗi thiết lập lấy từ đâu: 'custom field' | 'hồ sơ X' | 'mặc định'

    @property
    def kind(self):
        return 'device' if isinstance(self.obj, Device) else 'vm'

    @property
    def method_label(self):
        return METHOD_LABEL.get(self.method, self.method)

    @property
    def uses_snmp(self):
        return self.method in ('snmp', 'auto')

    @property
    def uses_ssh(self):
        return self.method == 'ssh'


class Resolver:
    """Tải hồ sơ một lần, phân giải nhiều đối tượng (không query thêm cho mỗi đối tượng nếu đã prefetch tags)."""

    def __init__(self):
        self.profiles = []
        # Tag job đang bật, theo slug tag: monitor -> (job, [template pk]); maintenance / inventory -> job
        self.monitor_jobs, self.other_jobs = {}, {}
        for j in (TagJob.objects.filter(enabled=True).select_related('tag', 'ssh_credential', 'snmp_credential')
                  .prefetch_related('templates')):
            if j.job_type == 'monitor':
                j._tpl = [t.pk for t in j.templates.all()]
                self.monitor_jobs[j.tag.slug] = j
            else:
                self.other_jobs.setdefault(j.job_type, {})[j.tag.slug] = j
        # tag "monitor" luôn có tác dụng (tương thích cũ), trừ khi tag job của nó bị tắt
        legacy = set() if TagJob.objects.filter(tag__slug=TAG_MONITOR, enabled=False).exists() else {TAG_MONITOR}
        self.monitor_slugs = set(self.monitor_jobs) | legacy
        for p in (MonitorProfile.objects.filter(enabled=True).select_related('credential', 'ssh_credential')
                  .prefetch_related('sites', 'roles', 'platforms', 'device_types', 'clusters', 'match_tags',
                                    'templates')):
            p._f = {
                'site': {x.pk for x in p.sites.all()}, 'role': {x.pk for x in p.roles.all()},
                'platform': {x.pk for x in p.platforms.all()}, 'device_type': {x.pk for x in p.device_types.all()},
                'cluster': {x.pk for x in p.clusters.all()}, 'tag': {x.pk for x in p.match_tags.all()},
            }
            p._tpl = [t.pk for t in p.templates.all()]
            self.profiles.append(p)
        self.has_auto = any(p.auto_enroll for p in self.profiles)
        self._cache = {}

    # ---------------------------------------------------------------- khớp hồ sơ
    @staticmethod
    def _tags(obj):
        return {t.slug: t.pk for t in obj.tags.all()}

    def match(self, obj, tags=None):
        tags = tags if tags is not None else self._tags(obj)
        is_dev = isinstance(obj, Device)
        for p in self.profiles:
            f = p._f
            if p.object_kind == 'device' and not is_dev or p.object_kind == 'vm' and is_dev:
                continue
            if f['site'] and obj.site_id not in f['site']:
                continue
            if f['role'] and obj.role_id not in f['role']:
                continue
            if f['platform'] and obj.platform_id not in f['platform']:
                continue
            if f['device_type'] and (not is_dev or obj.device_type_id not in f['device_type']):
                continue
            if f['cluster'] and obj.cluster_id not in f['cluster']:
                continue
            if f['tag'] and not (f['tag'] & set(tags.values())):
                continue
            return p
        return None

    # ---------------------------------------------------------------- phân giải
    def resolve(self, obj):
        key = (type(obj), obj.pk)
        if key in self._cache:
            return self._cache[key]
        cf = obj.custom_field_data or {}
        tags = self._tags(obj)
        prof = self.match(obj, tags)
        job = self.job_for(obj, tags)
        c = HostConfig(obj=obj, profile=prof, tag_job=job)
        pname = f'profile "{prof}"' if prof else ''
        jname = f'tag job "{job.tag}"' if job else ''

        def pick(name, cf_val, job_val, prof_val, default):
            if cf_val not in (None, '', []):
                c.origin[name] = 'custom field'
                return cf_val
            if job is not None and job_val not in (None, '', []):
                c.origin[name] = jname
                return job_val
            if prof is not None and prof_val not in (None, '', []):
                c.origin[name] = pname
                return prof_val
            c.origin[name] = 'default'
            return default

        c.method = pick('method', cf.get('mon_method'), job.method if job else None,
                        prof.method if prof else None, DEFAULT_METHOD)
        c.ports = pick('ports', parse_ports(cf.get('mon_ports')), parse_ports(job.tcp_ports) if job else [],
                       parse_ports(prof.tcp_ports) if prof else [], list(DEFAULT_PORTS))
        c.address = pick('address', (cf.get('mon_address') or '').strip(),
                         self._address(obj, job.address_source) if job and job.address_source else '',
                         self._address(obj, prof.address_source) if prof else '', self._address(obj, 'primary_ip4'))
        if cf.get('mon_snmp_community'):
            c.snmp = dict(DEFAULT_SNMP, community=cf['mon_snmp_community'], name='custom field mon_snmp_community')
            c.origin['snmp'] = 'custom field'
        elif job is not None and job.snmp_credential_id:
            c.snmp = job.snmp_credential.as_spec()
            c.origin['snmp'] = jname
        elif prof is not None and prof.credential_id:
            c.snmp = prof.credential.as_spec()
            c.origin['snmp'] = pname
        else:
            c.snmp = dict(DEFAULT_SNMP)
            c.origin['snmp'] = 'default'
        ssh_cred = (job.ssh_credential if job is not None and job.ssh_credential_id else None) or \
            (prof.ssh_credential if prof is not None and prof.ssh_credential_id else None)
        if ssh_cred is not None:
            c.origin['ssh'] = jname if job is not None and job.ssh_credential_id else pname
            c.ssh_name = ssh_cred.name
            try:
                c.ssh = ssh_cred.as_spec()
            except ValueError as exc:                     # MON_CRED_KEY đổi -> không giải mã được
                c.ssh, c.reason = None, str(exc)

        tagged = bool(self.monitor_slugs & set(tags))
        active = getattr(obj, 'status', 'active') == 'active'
        auto = bool(prof and prof.auto_enroll and (active or not prof.active_only))
        c.zabbix = TAG_ZABBIX in tags or bool(prof and prof.zabbix_sync and (tagged or auto))
        if TAG_EXCLUDE in tags:
            c.state, c.reason = 'excluded', f'Excluded by tag "{TAG_EXCLUDE}"'
        elif not tagged and not auto:
            if prof and prof.auto_enroll:
                c.state = 'inactive'
                c.reason = f'Matches profile "{prof}" but status is {obj.get_status_display()} (profile requires Active)'
            else:
                c.state = 'not_enrolled'
                c.reason = (f'Not enrolled: add a monitoring tag ({", ".join(sorted(self.monitor_slugs))}) '
                            'or create an auto-enroll monitoring profile')
        elif c.method != 'docker' and not c.address:
            c.state, c.reason = 'no_address', 'No address: set Primary IPv4 (or custom field Monitor address)'
        elif c.method == 'ssh' and c.ssh is None:
            c.state = 'no_address'
            c.reason = c.reason or 'Method SSH but no SSH credential (set it on the tag job or the profile)'
        else:
            c.state = 'monitored'
            c.monitored = True
            c.source = 'tag' if tagged else 'profile'
            if c.method == 'docker':
                c.address = c.address or obj.name
        self._cache[key] = c
        return c

    @staticmethod
    def _address(obj, source):
        if source == 'name':
            return obj.name or ''
        if source == 'oob_ip' and getattr(obj, 'oob_ip_id', None):
            return str(obj.oob_ip.address.ip)
        return str(obj.primary_ip4.address.ip) if obj.primary_ip4_id else ''

    def job_for(self, obj, tags=None):
        """Tag job Monitor đầu tiên (theo tên tag) khớp tag của máy và loại đối tượng."""
        tags = tags if tags is not None else self._tags(obj)
        for slug in sorted(set(tags) & set(self.monitor_jobs)):
            j = self.monitor_jobs[slug]
            if j.applies_to(obj):
                return j
        return None

    def jobs_of_type(self, obj, job_type, tags=None):
        """Các tag job (inventory / maintenance) đang áp cho máy."""
        tags = tags if tags is not None else self._tags(obj)
        jobs = self.other_jobs.get(job_type, {})
        return [jobs[s] for s in sorted(set(tags) & set(jobs)) if jobs[s].applies_to(obj)]

    def templates_for(self, obj):
        if isinstance(obj, (Device, VirtualMachine)):
            c = self.resolve(obj)
            tpl = list(c.profile._tpl) if c.profile is not None else []
            if c.tag_job is not None:
                tpl += [t for t in c.tag_job._tpl if t not in tpl]
            return tpl
        return []

    # ---------------------------------------------------------------- danh sách
    def queryset(self, model, only_candidates=True):
        qs = model.objects.select_related('primary_ip4', 'site', 'role', 'platform', 'cluster')
        if model is Device:
            qs = qs.select_related('oob_ip', 'device_type')
        qs = qs.prefetch_related('tags')
        if only_candidates and not self.has_auto:
            # không có hồ sơ tự đưa vào -> chỉ cần xét host có tag giám sát
            qs = qs.filter(tags__slug__in=self.monitor_slugs)
        return qs.distinct()

    def all_configs(self, only_candidates=False):
        return [self.resolve(o) for m in (Device, VirtualMachine) for o in self.queryset(m, only_candidates)]

    def monitored(self):
        return [c for c in self.all_configs(only_candidates=True) if c.monitored]
