# Clear data (Monitor → Settings → Clear data): xoá dữ liệu theo nhóm đã chọn (hoặc tất cả) và ROLLBACK được.
#
# Cách làm cho chắc chắn khôi phục đúng:
#   - Xoá từng đối tượng bằng obj.delete() như giao diện NetBox (signal, changelog, cable path chạy như thường).
#   - Trước khi xoá, Collector của Django liệt kê MỌI đối tượng sẽ bị xoá dây chuyền (interface, IP, MAC, tag,
#     cable termination...) và các trường sẽ bị đặt NULL (vd. primary IP của Device) -> lưu bản sao đầy đủ
#     (Django serializer, giữ nguyên khoá chính) vào ClearBatch.
#   - Đối tượng bị signal của NetBox sửa trong lúc xoá -> lấy giá trị cũ từ changelog (prechange_data) của chính lần xoá.
#   - Rollback: ghi lại nguyên trạng (raw save, đúng pk) theo thứ tự ngược, trả các trường NULL, rồi dựng lại cable
#     bằng Cable.save() (NetBox tự tạo termination + cable path), dựng lại bộ đếm / prefix / chỉ mục tìm kiếm.
#   - Lịch sử số liệu giám sát (History / Trend) và cache (cable path, chỉ mục tìm kiếm) không lưu: dựng lại được
#     hoặc quá lớn. Item / Problem không bị xoá theo Device (liên kết GenericForeignKey) nên tự khớp lại khi rollback.
#   - Toàn bộ chạy trong MỘT transaction: lỗi giữa chừng = không xoá gì / không khôi phục gì.
import io
import json
import threading
from contextlib import contextmanager
from collections import defaultdict

from django.apps import apps
from django.contrib.contenttypes.models import ContentType
from django.core import serializers
from django.core.management import call_command
from django.db import DEFAULT_DB_ALIAS, models, transaction
from django.db.models import ProtectedError, Q, RestrictedError
from django.db.models.deletion import Collector
from django.utils import timezone

from netbox.jobs import JobRunner
from netbox.models.deletion import CustomCollector, DeleteMixin
from utilities.request import apply_request_processors

from dcim.models import (
    Cable, CableTermination, Device, DeviceRole, DeviceType, Interface, Manufacturer, Platform, Site,
)
from ipam.models import IPAddress, IPRange, Prefix
from virtualization.models import Cluster, VirtualMachine, VMInterface

from .models import ClearBatch, NetworkMap, NetworkMapObject, Problem, ScanCandidate

MAX_OBJECTS = 50000                       # chặn xoá quá lớn trong một request (gunicorn timeout 120 s)
SCAN_TAGS = ('discovered', 'scan-unverified')
NO_SNAPSHOT = {'netbox_monitor.history', 'netbox_monitor.trend', 'dcim.cablepath', 'extras.cachedvalue', 'core.job'}
CABLE_FIELDS = ('cable', 'cable_end', 'cable_connector', 'cable_positions', '_path')
SKIP_ATTNAMES = {'cable_id', 'cable_end', 'cable_connector', 'cable_positions', '_path_id', 'last_updated'}


def _label(model):
    return model._meta.label_lower


def _owned(model):
    """pk các đối tượng do Network map tạo."""
    ct = ContentType.objects.get_for_model(model)
    return NetworkMapObject.objects.filter(object_type=ct).values('object_id')


def _scoped(qs, scope):
    """scope = 'discovered': chỉ đối tượng do Scan / Network map / Discovery tạo (tag discovered, scan-unverified
    hoặc thuộc NetworkMapObject)."""
    if scope != 'discovered':
        return qs
    model = qs.model
    cond = Q(pk__in=_owned(model))
    if hasattr(model, 'tags'):
        cond |= Q(tags__slug__in=SCAN_TAGS)
    return qs.filter(cond).distinct()


# ------------------------------------------------------------------------------------------------ nhóm dữ liệu
def _devices(p):
    qs = _scoped(Device.objects.all(), p['scope'])
    return qs.filter(site=p['site']) if p['site'] else qs


def _vms(p):
    qs = _scoped(VirtualMachine.objects.all(), p['scope'])
    return qs.filter(Q(site=p['site']) | Q(cluster___site=p['site'])) if p['site'] else qs


def _ips(p):
    qs = IPAddress.objects.all()
    if p['scope'] == 'discovered' or p['site']:
        # IP của máy trong phạm vi + (scope discovered) IP gắn tag / do map tạo
        iface = Interface.objects.filter(device__in=_devices(p)).values('pk')
        vmif = VMInterface.objects.filter(virtual_machine__in=_vms(p)).values('pk')
        cond = Q(assigned_object_type=ContentType.objects.get_for_model(Interface), assigned_object_id__in=iface) | \
            Q(assigned_object_type=ContentType.objects.get_for_model(VMInterface), assigned_object_id__in=vmif)
        if p['scope'] == 'discovered' and not p['site']:
            cond |= Q(pk__in=_scoped(IPAddress.objects.all(), 'discovered').values('pk'))
        qs = qs.filter(cond).distinct()
    return qs


def _cables(p):
    qs = _scoped(Cable.objects.all(), p['scope'])
    return qs.filter(terminations___site=p['site']).distinct() if p['site'] else qs


def _device_cables(p):
    """Cable nối vào thiết bị sắp xoá (xoá trước để không còn cable cụt một đầu)."""
    return Cable.objects.filter(terminations___device__in=_devices(p)).distinct()


def _clusters(p):
    qs = _scoped(Cluster.objects.all(), p['scope'])
    return qs.filter(_site=p['site']) if p['site'] else qs


def _prefixes(p):
    qs = _scoped(Prefix.objects.all(), p['scope'])
    return qs.filter(_site=p['site']) if p['site'] else qs


def _ranges(p):
    qs = _scoped(IPRange.objects.all(), p['scope'])
    return qs.none() if p['site'] else qs


def _problems(p):
    qs = Problem.objects.all()
    if p['scope'] == 'discovered' or p['site']:
        qs = qs.filter(Q(object_type=ContentType.objects.get_for_model(Device), object_id__in=_devices(p).values('pk'))
                       | Q(object_type=ContentType.objects.get_for_model(VirtualMachine),
                           object_id__in=_vms(p).values('pk')))
    return qs


def _candidates(p):
    qs = ScanCandidate.objects.all()
    return qs.filter(site=p['site']) if p['site'] else qs


def _maps(p):
    qs = NetworkMap.objects.all()
    return qs.filter(site=p['site']) if p['site'] else qs


def _unused(qs, p, **empty):
    qs = _scoped(qs, p['scope'])
    return qs.filter(**{f'{k}__isnull': True for k in empty}).distinct()


def _sites(p):
    qs = _scoped(Site.objects.all(), p['scope'])
    return qs.filter(pk=p['site'].pk) if p['site'] else qs


# key, nhãn, mô tả, [hàm trả queryset theo thứ tự xoá]. Thứ tự danh sách = thứ tự xoá (phụ thuộc trước).
CATEGORIES = [
    ('problems', 'Problems (alerts)', 'Active and resolved problems of the hosts.', [_problems]),
    ('scan_candidates', 'Scan: hosts waiting for review', 'Review new hosts list, External marks included.',
     [_candidates]),
    ('network_maps', 'Network maps', 'Map records and revisions (uploaded files). Devices and cables stay.', [_maps]),
    ('cables', 'Cables', 'Cables and their terminations.', [_cables]),
    ('ip_addresses', 'IP addresses', 'IP addresses (primary IP of a host is cleared too).', [_ips]),
    ('virtual_machines', 'Virtual machines', 'With VM interfaces, virtual disks and their IP addresses.', [_vms]),
    ('devices', 'Devices', 'With interfaces, ports, inventory items, MAC addresses, their IP addresses and cables.',
     [_device_cables, _devices]),
    ('clusters', 'Clusters', 'Clusters (VMs inside must be cleared first, otherwise the cluster is skipped).',
     [_clusters]),
    ('prefixes', 'Prefixes & IP ranges', 'IPAM prefixes and IP ranges.', [_prefixes, _ranges]),
    ('device_types', 'Device types & manufacturers (unused)', 'Only types / manufacturers no object uses any more.',
     [lambda p: _unused(DeviceType.objects.all(), p, instances=1),
      lambda p: _unused(Manufacturer.objects.all(), p, device_types=1, module_types=1, platforms=1,
                        inventory_items=1)]),
    ('device_roles', 'Device roles (unused)', 'Only roles no device / VM uses.',
     [lambda p: _unused(DeviceRole.objects.all(), p, devices=1, virtual_machines=1, children=1)]),
    ('platforms', 'Platforms (unused)', 'Only platforms no device / VM uses.',
     [lambda p: _unused(Platform.objects.all(), p, devices=1, virtual_machines=1, children=1)]),
    ('sites', 'Sites', 'With locations and racks. A site that still has devices / VMs is skipped.', [_sites]),
]
CAT_KEYS = [c[0] for c in CATEGORIES]
CAT_INFO = {c[0]: c for c in CATEGORIES}


def plan_from(data):
    """Đọc lựa chọn từ form (GET/POST)."""
    cats = [k for k in data.getlist('cat') if k in CAT_INFO] if hasattr(data, 'getlist') else \
        [k for k in data.get('cat', []) if k in CAT_INFO]
    scope = 'discovered' if data.get('scope') == 'discovered' else 'all'
    site = Site.objects.filter(pk=data.get('site')).first() if str(data.get('site') or '').isdigit() else None
    return {'cats': sorted(set(cats), key=CAT_KEYS.index), 'scope': scope, 'site': site}


def plan_to_dict(p):
    """Kế hoạch -> dict thuần (đưa vào job nền / lưu job.data)."""
    return {'cat': list(p['cats']), 'scope': p['scope'], 'site': p['site'].pk if p['site'] else ''}


def category_counts(p):
    """Số đối tượng chính của từng nhóm (chưa tính xoá dây chuyền)."""
    out = {}
    for key, _, _, builders in CATEGORIES:
        try:
            out[key] = builders[-1](p).count()
        except Exception:
            out[key] = None
    return out


# ------------------------------------------------------------------------------------------------ sự kiện
# Mỗi đối tượng bị xoá, NetBox đóng gói một "event" (serializer REST đầy đủ) cho event rule / webhook — chiếm quá nửa
# thời gian xoá. Khi không có event rule nào bật (không ai nhận) hoặc khi chạy thử (sự kiện bị huỷ) thì bỏ bước này.
# Cờ theo từng luồng nên request khác chạy song song không bị ảnh hưởng.
_events = threading.local()


def _install_event_skip():
    import core.signals as cs
    if getattr(cs, '_nbmon_event_skip', False) or not hasattr(cs, 'enqueue_event'):
        return
    original = cs.enqueue_event

    def enqueue_event(*args, **kwargs):
        if getattr(_events, 'off', False):
            return None
        return original(*args, **kwargs)

    cs.enqueue_event = enqueue_event
    cs._nbmon_event_skip = True


@contextmanager
def events_off(force=False):
    from extras.models import EventRule
    off = force or not EventRule.objects.filter(enabled=True).exists()
    if off:
        _install_event_skip()
    prev = getattr(_events, 'off', False)
    _events.off = off
    try:
        yield off
    finally:
        _events.off = prev


# ------------------------------------------------------------------------------------------------ xoá
class TooBig(Exception):
    pass


def _serialize(model, pks):
    rows = []
    pks = list(pks)
    # serializer đọc quan hệ nhiều-nhiều từng đối tượng một -> nạp sẵn
    m2m = [f.name for f in model._meta.many_to_many
           if getattr(f, 'remote_field', None) and getattr(f.remote_field.through._meta, 'auto_created', False)]
    for i in range(0, len(pks), 500):
        qs = model._base_manager.filter(pk__in=pks[i:i + 500])
        if m2m:
            qs = qs.prefetch_related(*m2m)
        rows += json.loads(serializers.serialize('json', qs))
    return rows


def _collector_for(obj):
    """Bộ xoá giống hệt obj.delete() để chỉ liệt kê một lần rồi xoá luôn bằng chính nó.
    None = model tự viết lại delete() -> gọi obj.delete() (liệt kê thêm một lần, kết quả như nhau)."""
    method = type(obj).delete
    if method is DeleteMixin.delete:
        return CustomCollector(using=DEFAULT_DB_ALIAS, origin=obj)
    if method is models.Model.delete or isinstance(obj, Cable):
        return Collector(using=DEFAULT_DB_ALIAS, origin=obj) if method is models.Model.delete else \
            CustomCollector(using=DEFAULT_DB_ALIAS, origin=obj)
    return None


def _delete(obj, col):
    if col is None:
        obj.delete()
        return
    if isinstance(obj, Cable):                    # như Cable.delete(): đánh dấu để signal không dò path thừa
        pk = obj.pk
        Cable._track_deletion(pk)
        try:
            col.delete()
        finally:
            Cable._untrack_deletion(pk)
    else:
        col.delete()


def _execute(p, snapshot):
    """Xoá theo kế hoạch p. Trả (thống kê, payload). Gọi bên trong transaction."""
    counts = defaultdict(int)          # nhãn loại đối tượng -> số bị xoá (kể cả dây chuyền)
    skipped = []                       # (đối tượng, lý do)
    chunks, field_updates = [], []
    total = 0
    nosnap = [0]                       # dòng lịch sử giám sát bị xoá theo (không lưu bản sao)
    for key in p['cats']:
        for builder in CAT_INFO[key][3]:
            qs = builder(p)
            model = qs.model
            pks = list(qs.values_list('pk', flat=True).distinct())
            for pk in pks:
                obj = model.objects.filter(pk=pk).first()
                if obj is None:                         # đã bị xoá dây chuyền ở bước trước
                    continue
                own = _collector_for(obj)
                col = own or CustomCollector(using=DEFAULT_DB_ALIAS, origin=obj)
                try:
                    col.collect([obj])
                except (ProtectedError, RestrictedError) as exc:
                    used = list(getattr(exc, 'protected_objects', None) or getattr(exc, 'restricted_objects', []))
                    names = ', '.join(str(o) for o in used[:3]) + (' ...' if len(used) > 3 else '')
                    skipped.append((f'{model._meta.verbose_name} {obj}', f'still used by {len(used)}: {names}'))
                    continue
                # Liệt kê mọi đối tượng sẽ bị xoá (theo thứ tự xoá của Django)
                col.sort()
                victims = [(m, {o.pk for o in objs}) for m, objs in col.data.items()]
                for qs_fast in col.fast_deletes:
                    victims.append((qs_fast.model, set(qs_fast.values_list('pk', flat=True))))
                n = sum(len(v) for _, v in victims)
                total += n
                if total > MAX_OBJECTS:
                    raise TooBig(f'Quá {MAX_OBJECTS} đối tượng trong một lần — chọn ít nhóm hơn hoặc lọc theo site.')
                for m, v in victims:
                    counts[str(m._meta.verbose_name_plural)] += len(v)
                    if _label(m) in ('netbox_monitor.history', 'netbox_monitor.trend'):
                        nosnap[0] += len(v)
                if snapshot:
                    chunk = []
                    for m, v in victims:
                        if _label(m) not in NO_SNAPSHOT and v:
                            chunk += _serialize(m, v)
                    chunks.append(chunk)
                    for (field, value), groups in col.field_updates.items():
                        for objs in groups:
                            for inst in objs:
                                field_updates.append([_label(inst._meta.model), inst.pk, field.attname,
                                                      getattr(inst, field.attname)])
                try:
                    with transaction.atomic():
                        _delete(obj, own)
                except Exception as exc:                # signal / validate của NetBox từ chối -> bỏ qua đối tượng này
                    total -= n
                    for m, v in victims:
                        counts[str(m._meta.verbose_name_plural)] -= len(v)
                    if snapshot:
                        chunks.pop()
                    skipped.append((f'{model._meta.verbose_name} {obj}', str(exc)[:200]))
    stats = {'counts': {k: v for k, v in sorted(counts.items()) if v > 0}, 'total': total,
             'skipped': skipped[:200], 'skipped_count': len(skipped),
             'history': nosnap[0]}
    return stats, {'chunks': chunks, 'field_updates': field_updates}


def _changed_by_signals(request_id):
    """Giá trị cũ của đối tượng bị signal NetBox sửa trong lần xoá (lấy từ changelog của chính request này)."""
    from core.models import ObjectChange
    out = []
    for oc in ObjectChange.objects.filter(request_id=request_id, action='update').order_by('pk'):
        pre, post = oc.prechange_data or {}, oc.postchange_data or {}
        diff = {k: pre[k] for k in pre if pre.get(k) != post.get(k)}
        if diff:
            out.append([oc.changed_object_type.app_label + '.' + oc.changed_object_type.model,
                        oc.changed_object_id, diff])
    return out


def preview(p, request=None):
    """Chạy thử trong transaction rồi huỷ: số đối tượng sẽ bị xoá thật (kể cả dây chuyền), DB không đổi."""
    from core.signals import clear_events
    out = {}
    try:
        with events_off(force=True), transaction.atomic():
            out, _ = _execute(p, snapshot=False)
            raise _Rollback
    except _Rollback:
        pass
    except TooBig as exc:
        out = {'error': str(exc)}
    finally:
        if request is not None:
            clear_events.send(request)          # không gửi webhook / event rule cho lần chạy thử
    return out


def clear(p, request):
    """Xoá thật + lưu ClearBatch. Trả ClearBatch (None nếu không có gì để xoá)."""
    with events_off(), transaction.atomic():
        stats, payload = _execute(p, snapshot=True)
        if not stats['total']:
            return None, stats
        payload['updates'] = _changed_by_signals(request.id)
        batch = ClearBatch.objects.create(
            user=request.user, object_count=stats['total'], payload=payload,
            summary={'categories': [CAT_INFO[k][1] for k in p['cats']], 'cat_keys': p['cats'], 'scope': p['scope'],
                     'site': str(p['site']) if p['site'] else '', 'counts': stats['counts'],
                     'skipped_count': stats['skipped_count'], 'history': stats['history']})
    return batch, stats


# ------------------------------------------------------------------------------------------------ rollback
class RestoreError(Exception):
    pass


def _to_value(model, name, value):
    """Giá trị từ changelog (dạng serializer) -> (attname, giá trị python) để QuerySet.update()."""
    try:
        field = model._meta.get_field(name)
    except Exception:
        return None, None
    if not getattr(field, 'concrete', False) or field.many_to_many:
        return None, None
    if field.is_relation:
        return field.attname, value
    return field.attname, field.to_python(value)


def restore(batch, request):
    """Khôi phục mọi đối tượng của batch. Lỗi -> RestoreError, DB không đổi."""
    from core.models import ObjectChange
    from netbox.search.backends import search_backend
    if batch.status != 'cleared':
        raise RestoreError('Lần clear này đã được khôi phục rồi.')
    payload = batch.payload or {}
    restored = defaultdict(list)
    cables, terms = {}, defaultdict(list)
    already = 0
    warnings = []
    try:
        with events_off(), transaction.atomic():
            # 1. Ghi lại nguyên trạng, thứ tự ngược với lúc xoá (cha trước con)
            for chunk in reversed(payload.get('chunks', [])):
                for rec in reversed(chunk):
                    label = rec['model']
                    if label == 'dcim.cable':
                        cables[rec['pk']] = rec
                        continue
                    if label == 'dcim.cabletermination':
                        terms[rec['fields']['cable']].append(rec)
                        continue
                    if label in NO_SNAPSHOT:
                        continue
                    model = apps.get_model(label)
                    if model._base_manager.filter(pk=rec['pk']).exists():
                        already += 1
                        continue
                    fields = dict(rec['fields'])
                    for f in CABLE_FIELDS:              # cable dựng lại ở bước 4
                        if f in fields:
                            fields[f] = None
                    for d in serializers.deserialize('python', [{**rec, 'fields': fields}], ignorenonexistent=True):
                        d.save()
                        restored[model].append(d.object)
            # 2. Trường bị Django đặt NULL khi xoá (primary IP, ...)
            for label, pk, attname, value in reversed(payload.get('field_updates', [])):
                if attname in SKIP_ATTNAMES:
                    continue
                apps.get_model(label)._base_manager.filter(pk=pk).update(**{attname: value})
            # 3. Đối tượng bị signal NetBox sửa trong lúc xoá -> trả giá trị cũ (theo changelog)
            for label, pk, diff in reversed(payload.get('updates', [])):
                try:
                    model = apps.get_model(label)
                except LookupError:
                    continue
                obj = model._base_manager.filter(pk=pk).first()
                if obj is None:
                    continue
                values = {}
                for name, value in diff.items():
                    if name == 'custom_fields':
                        values['custom_field_data'] = value or {}
                        continue
                    if name == 'tags':
                        continue
                    attname, val = _to_value(model, name, value)
                    if attname and attname not in SKIP_ATTNAMES:
                        values[attname] = val
                if values:
                    model._base_manager.filter(pk=pk).update(**values)
            # 4. Cable: tạo lại bằng Cable.save() để NetBox tự tạo termination + cable path + changelog
            for pk, rec in sorted(cables.items()):
                if Cable.objects.filter(pk=pk).exists():
                    already += 1
                    continue
                ends = {'A': [], 'B': []}
                missing = False
                for t in sorted(terms.get(pk, []), key=lambda r: (r['fields'].get('connector') or 0, r['pk'])):
                    ct = ContentType.objects.get_for_id(t['fields']['termination_type'])
                    target = ct.model_class()._base_manager.filter(pk=t['fields']['termination_id']).first()
                    if target is None or getattr(target, 'cable_id', None):
                        missing = True
                        break
                    ends[t['fields']['cable_end']].append(target)
                if missing or not ends['A'] or not ends['B']:
                    warnings.append(f'Cable #{pk}: một đầu không còn hoặc đã nối cable khác — bỏ qua')
                    continue
                d = next(serializers.deserialize('python', [rec], ignorenonexistent=True))
                cable = d.object
                cable._state.adding = True
                cable.a_terminations = ends['A']
                cable.b_terminations = ends['B']
                cable.save()
                restored[Cable].append(cable)
            # 5. Dựng lại dữ liệu cache của NetBox
            if Prefix in restored or IPRange in restored:
                call_command('rebuild_prefixes', verbosity=0, stdout=io.StringIO())
            call_command('trace_paths', no_input=True, verbosity=0, stdout=io.StringIO())
            call_command('calculate_cached_counts', verbosity=0, stdout=io.StringIO())
            # 6. Changelog "create" cho đối tượng ghi lại (cable đã có changelog từ Cable.save())
            changes = []
            for model, objs in restored.items():
                if model is Cable:
                    continue
                for obj in objs:
                    if hasattr(obj, 'to_objectchange'):
                        try:
                            obj.refresh_from_db()
                            oc = obj.to_objectchange('create')
                        except Exception:
                            continue
                        oc.user = request.user
                        oc.user_name = request.user.username
                        oc.request_id = request.id
                        changes.append(oc)
            ObjectChange.objects.bulk_create(changes, batch_size=500)
            batch.status = 'restored'
            batch.restored = timezone.now()
            batch.restored_by = request.user
            batch.message = '\n'.join(warnings[:200])
            batch.save()
    except RestoreError:
        raise
    except Exception as exc:
        raise RestoreError(f'{type(exc).__name__}: {exc}') from exc
    # Chỉ mục tìm kiếm (ngoài transaction, lỗi không ảnh hưởng dữ liệu)
    for model, objs in restored.items():
        try:
            search_backend.cache(objs)
        except Exception:
            pass
    return {'restored': sum(len(v) for v in restored.values()), 'already': already, 'warnings': warnings}


class _Rollback(Exception):
    pass


# ------------------------------------------------------------------------------------------------ job nền
JOB_NAMES = {'preview': 'Clear data: preview', 'clear': 'Clear data: clear', 'restore': 'Clear data: rollback'}


class ClearJob(JobRunner):
    """Chạy trên netbox-worker (không bị giới hạn 120 s của gunicorn). Kết quả ghi vào job.data."""
    class Meta:
        name = 'Clear data'

    def run(self, op, plan=None, batch=None, request=None, **kwargs):
        result = {}
        with apply_request_processors(request):          # current_request -> changelog đúng user / request id
            if op == 'preview':
                result = preview(plan_from(plan), request)
            elif op == 'clear':
                try:
                    obj, stats = clear(plan_from(plan), request)
                    result = {**stats, 'batch': obj.pk if obj else None}
                except TooBig as exc:
                    result = {'error': str(exc)}
            elif op == 'restore':
                obj = ClearBatch.objects.filter(pk=batch).first()
                try:
                    if obj is None:
                        raise RestoreError('Không còn bản sao của lần clear này.')
                    result = restore(obj, request)
                except RestoreError as exc:
                    result = {'error': str(exc)}
                result['batch'] = batch
        self.job.data = {'op': op, 'plan': plan, 'result': result}
        self.job.save(update_fields=['data'])


def enqueue(op, request, plan=None, batch=None):
    from utilities.request import copy_safe_request
    return ClearJob.enqueue(name=JOB_NAMES[op], user=request.user, op=op, plan=plan, batch=batch,
                            request=copy_safe_request(request), job_timeout=3600)


def busy():
    """Job clear / rollback đang chờ hoặc đang chạy (không cho chạy chồng)."""
    from core.models import Job
    return Job.objects.filter(name__in=(JOB_NAMES['clear'], JOB_NAMES['restore']),
                              status__in=('pending', 'scheduled', 'running')).order_by('-created').first()
