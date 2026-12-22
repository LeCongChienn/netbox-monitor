# Menu "Monitor" trên thanh điều hướng.
# Nguyên tắc: mỗi chức năng một mục, không lặp lại thứ đã có ở Dashboard hoặc menu gốc của NetBox
# (trạng thái theo loại đối tượng = thẻ trên Dashboard; Jobs / Changelog / Custom fields / Tags = menu gốc).
# Nhóm theo câu hỏi người dùng: Đang xảy ra gì? (Monitoring) · Giám sát cái gì? (Hosts)
# · Kiểm kê (Inventory) · Báo cho ai? (Alerting) · Cấu hình ít dùng + thông tin đăng nhập (Settings).
# Không đặt link tới trang Script (trang đó có tab Source hiện mã Python; tab này cũng bị chặn ở nginx).
from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem


def _item(text, url=None, permissions=None, buttons=None, link=None):
    item = PluginMenuItem(link=link, link_text=text, permissions=permissions, buttons=buttons, auth_required=True)
    if url:
        item.url = url
    return item


def _button(title, icon, url=None, color=None, permissions=None, link=None):
    btn = PluginMenuButton(link=link, title=title, icon_class=icon, color=color, permissions=permissions)
    if url:
        btn.url = url
    return btn


def _add(model, title='Add'):
    """Nút Add cho model của plugin."""
    return _button(title, 'mdi mdi-plus-thick', link=f'plugins:netbox_monitor:{model}_add', color='green',
                   permissions=[f'netbox_monitor.add_{model}'])


def _add_core(link, perm, title='Add'):
    """Nút Add cho model gốc của NetBox (Contact, Contact role...)."""
    return _button(title, 'mdi mdi-plus-thick', link=link, color='green', permissions=[perm])


MAP_VIEW = ['dcim.view_device', 'virtualization.view_virtualmachine', 'dcim.view_cable']

# Bản gọn: 4 nhóm dùng hằng ngày, mỗi nhóm 2–4 mục; trang ít dùng thành nút nhỏ cạnh mục chính
# hoặc nằm trong nhóm Settings. Không bỏ trang nào — mọi URL cũ vẫn dùng được.
groups = [
    ('Monitoring', (
        # ⚠️ Thanh menu NetBox tô sáng mục có link nằm BẤT KỲ đâu trong URL hiện tại (regex, không neo):
        # link mục chính không được là tiền tố của trang khác (vd /plugins/monitor/) và không chứa "?".
        _item('Dashboard', link='plugins:netbox_monitor:dashboard', buttons=[
            _button('SLA report', 'mdi mdi-chart-timeline-variant', link='plugins:netbox_monitor:sla',
                    permissions=['netbox_monitor.view_item'])]),
        # /problems/ không kèm bộ lọc tự chuyển sang ?status=active
        _item('Problems', '/plugins/monitor/problems/', ['netbox_monitor.view_problem'], buttons=[
            _button('Full history', 'mdi mdi-history', '/plugins/monitor/problems/?status=',
                    permissions=['netbox_monitor.view_problem']),
        ]),
        _item('Latest data', link='plugins:netbox_monitor:latest', permissions=['netbox_monitor.view_item']),
        _item('Network maps', link='plugins:netbox_monitor:networkmap_list',
              permissions=['netbox_monitor.view_networkmap'], buttons=[
                  _button('Live topology (all sites)', 'mdi mdi-graph-outline', link='plugins:netbox_monitor:map',
                          permissions=MAP_VIEW),
              ]),
    )),

    # Giám sát cái gì: gắn tag vào Device/VM = chạy việc (Monitor / Inventory SSH / Maintenance)
    ('Hosts', (
        # Nút bấm chạy quét mạng / SNMP / Zabbix sync / health check (thay cho trang Script gốc)
        _item('Scan & discovery', link='plugins:netbox_monitor:scan', permissions=['extras.view_script'], buttons=[
            _button('Review new hosts', 'mdi mdi-account-check-outline', link='plugins:netbox_monitor:scan_review',
                    permissions=['netbox_monitor.view_scancandidate'])]),
        _item('Monitoring coverage', link='plugins:netbox_monitor:coverage', permissions=['dcim.view_device'],
              buttons=[_button('Discovered devices', 'mdi mdi-radar', '/dcim/devices/?tag=discovered',
                               permissions=['dcim.view_device'])]),
        _item('Tag jobs', link='plugins:netbox_monitor:tagjob_list',
              permissions=['netbox_monitor.view_tagjob'], buttons=[_add('tagjob')]),
    )),

    # Kiểm kê tự động từ vCenter / Proxmox / BMC (collector chỉ đọc, chạy ngoài NetBox)
    ('Inventory', (
        _item('Inventory sync', link='plugins:netbox_monitor:inventory_overview',
              permissions=['netbox_monitor.view_inventoryrun'], buttons=[
                  _button('Sources', 'mdi mdi-server-network', link='plugins:netbox_monitor:inventorysource_list',
                          permissions=['netbox_monitor.view_inventorysource']),
                  _button('Runs', 'mdi mdi-history', link='plugins:netbox_monitor:inventoryrun_list',
                          permissions=['netbox_monitor.view_inventoryrun'])]),
        _item('Pending approvals', link='plugins:netbox_monitor:inventory_pending',
              permissions=['netbox_monitor.view_inventoryrun']),
    )),

    # Ai nhận cảnh báo, khi nào im lặng
    ('Alerting', (
        _item('Actions', link='plugins:netbox_monitor:action_list',
              permissions=['netbox_monitor.view_action'], buttons=[
                  _button('Email recipients (Contacts)', 'mdi mdi-account-multiple', link='tenancy:contact_list',
                          permissions=['tenancy.view_contact']),
                  _add('action')]),
        _item('Maintenance', link='plugins:netbox_monitor:maintenance_list',
              permissions=['netbox_monitor.view_maintenance'], buttons=[_add('maintenance')]),
    )),

    # Cấu hình ít khi đụng tới
    ('Settings', (
        _item('Templates & triggers', link='plugins:netbox_monitor:monitortemplate_list',
              permissions=['netbox_monitor.view_monitortemplate'], buttons=[
                  _button('Triggers', 'mdi mdi-flash', link='plugins:netbox_monitor:trigger_list',
                          permissions=['netbox_monitor.view_trigger'])]),
        _item('Monitoring profiles', link='plugins:netbox_monitor:monitorprofile_list',
              permissions=['netbox_monitor.view_monitorprofile']),
        _item('Web checks', link='plugins:netbox_monitor:webcheck_list',
              permissions=['netbox_monitor.view_webcheck'], buttons=[_add('webcheck')]),
        _item('Credentials (SSH)', link='plugins:netbox_monitor:sshcredential_list',
              permissions=['netbox_monitor.view_sshcredential'], buttons=[
                  _button('SNMP credentials', 'mdi mdi-key-variant',
                          link='plugins:netbox_monitor:snmpcredential_list',
                          permissions=['netbox_monitor.view_snmpcredential']),
                  _button('SSH host keys (trusted)', 'mdi mdi-shield-key',
                          link='plugins:netbox_monitor:sshhostkey_list',
                          permissions=['netbox_monitor.view_sshhostkey'])]),
        _item('On-call contacts', '/tenancy/contact-assignments/?role=on-call',
              ['tenancy.view_contactassignment'], buttons=[
                  _button('Contact roles', 'mdi mdi-badge-account', link='tenancy:contactrole_list',
                          permissions=['tenancy.view_contactrole'])]),
        _item('Inventory settings', link='plugins:netbox_monitor:inventory_settings',
              permissions=['netbox_monitor.change_inventorysettings']),
        _item('Zabbix', link='plugins:netbox_monitor:zabbix_settings',
              permissions=['netbox_monitor.change_zabbixsettings'], buttons=[
                  _button('Import hosts from Zabbix', 'mdi mdi-database-import', '/plugins/monitor/scan/zabbix-import/',
                          permissions=['extras.run_script'])]),
        _item('System status', link='plugins:netbox_monitor:system', permissions=['core.view_job']),
        # Xoá dữ liệu theo nhóm + rollback (view tự kiểm tra superuser)
        _item('Clear data', link='plugins:netbox_monitor:clear', permissions=['netbox_monitor.delete_clearbatch'],
              buttons=[_button('History & rollback', 'mdi mdi-backup-restore',
                               link='plugins:netbox_monitor:clear_history',
                               permissions=['netbox_monitor.delete_clearbatch'])]),
    )),
]

menu = PluginMenu(label='Monitor', groups=groups, icon_class='mdi mdi-heart-pulse')
