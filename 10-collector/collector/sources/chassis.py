"""Chassis blade — CHỈ ĐỌC. Kết quả: chassis (serial, model) + danh sách khe (slot -> serial blade).

kind: redfish  — Dell OME-Modular (MX7000), CMC mới, Lenovo CMM / XClarity Controller của chassis, BMC chassis chuẩn
                 Redfish: Chassis loại Enclosure, Links.Contains = các sled/blade, khe = Location.PartLocation.
kind: oneview  — HPE OneView (Synergy / BladeSystem c7000): /rest/enclosures + /rest/server-hardware.
"""
import logging

from ..safety import AuthError, ReadOnlySession, SourceError
from .redfish import RedfishClient, vendor_of

log = logging.getLogger('collector.chassis')

ENCLOSURE_TYPES = {'Enclosure', 'Shelf'}
BLADE_TYPES = {'Blade', 'Sled', 'Card', 'Module', 'Component'}


def _collect_redfish(target, breaker, secret):
    user = target.get('username') or secret(target, 'username')
    t = dict(target)
    t.setdefault('address', target.get('url', '').split('://')[-1].rstrip('/'))
    client = RedfishClient(t, breaker, user, secret(target, 'password'))
    root = client.get('/redfish/v1/', ok404=False)
    client.login()
    try:
        all_chassis = client.members(client.link(root, 'Chassis') or '/redfish/v1/Chassis')
        by_uri = {c.get('@odata.id'): c for c in all_chassis}
        out = []
        for c in all_chassis:
            if c.get('ChassisType') not in ENCLOSURE_TYPES:
                continue
            vendor = vendor_of(c.get('Manufacturer'))
            serial = (c.get('SKU') if vendor == 'Dell' and c.get('SKU') else c.get('SerialNumber') or '').strip()
            bays = []
            for link in (c.get('Links') or {}).get('Contains') or []:
                child = by_uri.get(link.get('@odata.id')) or client.get(link.get('@odata.id'))
                if not child or child.get('ChassisType') not in BLADE_TYPES:
                    continue
                cv = vendor_of(child.get('Manufacturer')) or vendor
                cserial = (child.get('SKU') if cv == 'Dell' and child.get('SKU') else child.get('SerialNumber') or '')
                loc = (child.get('Location') or {}).get('PartLocation') or {}
                slot = loc.get('LocationOrdinalValue') or loc.get('ServiceLabel') or child.get('Id')
                if cserial and (child.get('Status') or {}).get('State') != 'Absent':
                    bays.append({'slot': str(slot), 'serial': cserial.strip(), 'model': child.get('Model') or ''})
            out.append({'serial': serial, 'manufacturer': vendor, 'model': (c.get('Model') or '').strip(),
                        'name': c.get('Name') or target['name'], 'bays': bays,
                        'source': f"chassis:{target['name']}", 'target': target})
        return out
    finally:
        client.logout()


def _collect_oneview(target, breaker, secret):
    url = target.get('url') or f"https://{target['address']}"
    http = ReadOnlySession(url, breaker, verify=target.get('verify_tls', True), timeout=target.get('timeout', 30),
                           delay=target.get('delay', 0.3), name=f"oneview:{target['name']}")
    ver = (http.get_json('/rest/version') or {}).get('currentVersion', 800)
    http.s.headers['X-API-Version'] = str(min(int(ver), 4000))
    http.allow('POST', '/rest/login-sessions')
    r = http.request('POST', '/rest/login-sessions', json={
        'userName': target.get('username') or secret(target, 'username'), 'password': secret(target, 'password'),
        **({'authLoginDomain': target['domain']} if target.get('domain') else {})})
    if r.status_code >= 400 or not r.json().get('sessionID'):
        raise SourceError(f'{http.name}: đăng nhập lỗi HTTP {r.status_code}')
    http.s.headers['Auth'] = r.json()['sessionID']
    http.allow('DELETE', '/rest/login-sessions')
    try:
        def all_members(path):
            out, start = [], 0
            while True:
                page = http.get_json(f'{path}?start={start}&count=200')
                out += page.get('members') or []
                start += 200
                if start >= (page.get('total') or 0) or not page.get('members'):
                    return out
        servers = {s.get('uri'): s for s in all_members('/rest/server-hardware')}
        out = []
        for enc in all_members('/rest/enclosures'):
            bays = []
            for b in enc.get('deviceBays') or []:
                srv = servers.get(b.get('deviceUri'))
                if srv and srv.get('serialNumber'):
                    bays.append({'slot': str(b.get('bayNumber')), 'serial': srv['serialNumber'].strip(),
                                 'model': srv.get('model') or ''})
            out.append({'serial': (enc.get('serialNumber') or '').strip(), 'manufacturer': 'HPE',
                        'model': enc.get('enclosureModel') or enc.get('enclosureType') or '',
                        'name': enc.get('name'), 'bays': bays,
                        'source': f"chassis:{target['name']}", 'target': target})
        return out
    finally:
        try:
            http.request('DELETE', '/rest/login-sessions')
        except Exception as exc:
            log.warning('%s: logout lỗi: %s', http.name, exc)
        http.close()


def collect(target, breaker, secret):
    kind = target.get('kind', 'redfish')
    try:
        if kind == 'oneview':
            return _collect_oneview(target, breaker, secret)
        return _collect_redfish(target, breaker, secret)
    except (AuthError, SourceError):
        raise
    except Exception as exc:
        raise SourceError(f"chassis:{target['name']}: {type(exc).__name__}: {exc}") from None
