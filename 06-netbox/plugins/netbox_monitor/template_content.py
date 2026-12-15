# Chèn vào <head> mọi trang: đổi emoji trạng thái (🟢 / 🟡 / 🔴) của custom field mon_* thành tam giác màu
# có dấu chấm than trắng. Nhãn trong DB giữ nguyên emoji (ô chọn <option> không hiển thị được SVG).
from netbox.plugins import PluginTemplateExtension


class StatusIcons(PluginTemplateExtension):
    def head(self):
        return self.render('netbox_monitor/inc/status_icons.html')


template_extensions = [StatusIcons]
