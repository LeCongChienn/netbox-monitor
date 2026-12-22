"""Monitor → Settings → Zabbix: kết nối tới Zabbix có sẵn (tuỳ chọn), thử kết nối, mở Zabbix import.
Token chỉ ghi: ô để trống = giữ token cũ, không bao giờ hiện lại (lưu mã hoá MON_CRED_KEY)."""
from django import forms
from django.contrib import messages
from django.contrib.auth.mixins import PermissionRequiredMixin
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views import View

from utilities.forms.rendering import FieldSet  # noqa: F401  (giữ phong cách form NetBox)

from .models import ZabbixSettings


class ZabbixSettingsForm(forms.ModelForm):
    new_token = forms.CharField(
        label='API token', required=False, strip=True,
        widget=forms.PasswordInput(attrs={'autocomplete': 'new-password', 'class': 'form-control'}),
        help_text='Zabbix → User settings → API tokens (user chỉ đọc là đủ cho import + kéo problem). '
                  'Để trống = giữ token đã lưu.')
    clear_token = forms.BooleanField(label='Remove saved token', required=False)

    class Meta:
        model = ZabbixSettings
        fields = ('enabled', 'url', 'web_url', 'verify_tls', 'timeout', 'pull_problems')
        widgets = {'url': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'http://zabbix.example.local/api_jsonrpc.php'}),
                   'web_url': forms.TextInput(attrs={'class': 'form-control'}),
                   'timeout': forms.NumberInput(attrs={'class': 'form-control', 'min': 3, 'max': 120})}

    def clean_url(self):
        url = (self.cleaned_data.get('url') or '').strip()
        if url and not url.lower().startswith(('http://', 'https://')):
            raise forms.ValidationError('Must start with http:// or https://')
        return url

    def clean_web_url(self):
        url = (self.cleaned_data.get('web_url') or '').strip()
        if url and not url.lower().startswith(('http://', 'https://')):
            raise forms.ValidationError('Must start with http:// or https://')
        return url

    def clean_timeout(self):
        return min(max(self.cleaned_data.get('timeout') or 20, 3), 120)

    def clean(self):
        data = super().clean()
        has_token = bool(data.get('new_token')) or (bool(self.instance.token) and not data.get('clear_token'))
        if data.get('enabled') and not (data.get('url') and has_token):
            raise forms.ValidationError('To enable the connection enter the API URL and an API token.')
        return data


class ZabbixSettingsView(PermissionRequiredMixin, View):
    permission_required = 'netbox_monitor.change_zabbixsettings'
    template_name = 'netbox_monitor/zabbix_settings.html'

    def _ctx(self, request, form, test=None):
        from .zabbix import config
        obj = ZabbixSettings.load()
        cfg = config()
        return {'form': form, 'object': obj, 'has_token': bool(obj.token), 'saved': obj.pk and
                ZabbixSettings.objects.filter(pk=1).exists(), 'cfg': {k: v for k, v in cfg.items() if k != 'token'},
                'test': test, 'import_url': reverse('plugins:netbox_monitor:scan_run', args=['zabbix-import']),
                'sync_url': reverse('plugins:netbox_monitor:scan_run', args=['zabbix'])}

    def get(self, request):
        return render(request, self.template_name, self._ctx(request, ZabbixSettingsForm(instance=ZabbixSettings.load())))

    def post(self, request):
        obj = ZabbixSettings.load()
        form = ZabbixSettingsForm(request.POST, instance=obj)
        if not form.is_valid():
            return render(request, self.template_name, self._ctx(request, form))
        obj = form.save(commit=False)
        if form.cleaned_data.get('clear_token'):
            obj.token = ''
        if form.cleaned_data.get('new_token'):
            obj.token = form.cleaned_data['new_token']
        obj.updated_by = request.user
        test = None
        if request.POST.get('action') == 'test' or obj.enabled:
            from .zabbix import ZabbixAPI, test_connection
            from .crypto import decrypt
            token = form.cleaned_data.get('new_token') or ('' if form.cleaned_data.get('clear_token') else decrypt(obj.token))
            test = test_connection(ZabbixAPI(url=obj.url, token=token, timeout=obj.timeout, verify_tls=obj.verify_tls))
            obj.last_test, obj.last_version = timezone.now(), test['version'][:30]
            obj.last_error = '' if test['ok'] else test['error']
        obj.save()
        if test and test['ok']:
            messages.success(request, f"Saved. Connected to Zabbix {test['version']}: {test['hosts']} hosts, "
                                      f"{test['groups']} host groups readable.")
        elif test:
            messages.warning(request, f"Saved, but the connection test failed: {test['error']}")
        else:
            messages.success(request, 'Saved. Zabbix integration is ' + ('on.' if obj.enabled else 'off.'))
        return redirect('plugins:netbox_monitor:zabbix_settings')
