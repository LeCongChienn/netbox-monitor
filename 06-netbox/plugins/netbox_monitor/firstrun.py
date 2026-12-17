# Khởi tạo lần đầu: hệ thống KHÔNG có sẵn tài khoản/mật khẩu admin nào (không sinh mật khẩu vào .env).
#   - Khi chưa có quản trị viên đăng nhập được, mọi trang web bị chuyển tới /plugins/monitor/setup/
#     (API trả 503) -> người cài tự đặt tên đăng nhập + mật khẩu admin.
#   - Tạo xong: trang setup tự đóng (404), chuyển về /login/ để đăng nhập bằng tài khoản vừa tạo.
# "Quản trị viên đăng nhập được" = superuser đang active và có mật khẩu dùng được. Tài khoản hệ thống
# (monitor-system chạy job, superuser tạm lúc install.sh bootstrap collector) đều có mật khẩu "unusable"
# nên không tính -> không khoá mất trang setup.
from django import forms
from django.contrib import messages
from django.contrib.auth import get_user_model, logout
from django.contrib.auth.password_validation import password_validators_help_text_html, validate_password
from django.core.exceptions import ValidationError
from django.db import connection, transaction
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views import View

SETUP_URL_NAME = 'plugins:netbox_monitor:first_run_setup'
_ADVISORY_LOCK_KEY = 7310452001  # khoá Postgres: 2 người submit cùng lúc thì chỉ 1 người tạo được

_ready = False  # đã có admin -> cache trong tiến trình, không query lại mỗi request


def admin_exists():
    User = get_user_model()
    return (User.objects.filter(is_superuser=True, is_active=True)
            .exclude(password='').exclude(password__startswith='!').exists())


def needs_setup():
    global _ready
    if _ready:
        return False
    if admin_exists():
        _ready = True
        return False
    return True


class FirstRunMiddleware:
    """Chưa có admin -> chặn mọi trang, chuyển tới trang khởi tạo."""

    def __init__(self, get_response):
        self.get_response = get_response
        self._setup_path = None

    def __call__(self, request):
        if not _ready:
            if self._setup_path is None:
                self._setup_path = reverse(SETUP_URL_NAME)
            path = request.path_info
            if path != self._setup_path and not path.startswith('/static/') and needs_setup():
                if path.startswith('/api/') or path.startswith('/graphql/'):
                    return JsonResponse({'detail': 'NetBox chưa được khởi tạo: mở giao diện web để tạo tài khoản quản trị.'},
                                        status=503)
                return redirect(self._setup_path)
        return self.get_response(request)


class FirstRunForm(forms.Form):
    username = forms.CharField(label='Tên đăng nhập', max_length=150,
                               widget=forms.TextInput(attrs={'class': 'form-control', 'autofocus': True,
                                                             'autocomplete': 'username'}))
    email = forms.EmailField(label='Email (tuỳ chọn)', required=False,
                             widget=forms.EmailInput(attrs={'class': 'form-control', 'autocomplete': 'email'}))
    password = forms.CharField(label='Mật khẩu', strip=False,
                               widget=forms.PasswordInput(attrs={'class': 'form-control', 'autocomplete': 'new-password'}))
    password_confirm = forms.CharField(label='Nhập lại mật khẩu', strip=False,
                                       widget=forms.PasswordInput(attrs={'class': 'form-control',
                                                                         'autocomplete': 'new-password'}))

    def clean_username(self):
        User = get_user_model()
        username = self.cleaned_data['username'].strip()
        User._meta.get_field('username').run_validators(username)
        if User.objects.filter(username__iexact=username).exists():
            raise ValidationError('Tên đăng nhập này đã được dùng (tài khoản hệ thống), hãy chọn tên khác.')
        return username

    def clean(self):
        data = super().clean()
        pw, pw2 = data.get('password'), data.get('password_confirm')
        if pw and pw2 and pw != pw2:
            self.add_error('password_confirm', 'Hai mật khẩu không khớp.')
        elif pw and data.get('username'):
            User = get_user_model()
            try:
                validate_password(pw, user=User(username=data['username'], email=data.get('email') or ''))
            except ValidationError as e:
                self.add_error('password', e)
        return data


class FirstRunSetupView(View):
    """Không kế thừa LoginRequiredMixin: phải mở được khi chưa có ai đăng nhập. Chỉ hoạt động khi chưa có admin."""
    template_name = 'netbox_monitor/first_run.html'

    def _closed(self):
        return not needs_setup()

    def get(self, request):
        if self._closed():
            raise Http404
        return self._render(request, FirstRunForm())

    def post(self, request):
        if self._closed():
            raise Http404
        form = FirstRunForm(request.POST)
        if not form.is_valid():
            return self._render(request, form)
        User = get_user_model()
        with transaction.atomic():
            with connection.cursor() as cur:
                cur.execute('SELECT pg_advisory_xact_lock(%s)', [_ADVISORY_LOCK_KEY])
            if admin_exists():  # có người khác vừa tạo xong
                raise Http404
            User.objects.create_superuser(username=form.cleaned_data['username'],
                                          email=form.cleaned_data['email'] or '',
                                          password=form.cleaned_data['password'])
        global _ready
        _ready = True
        logout(request)
        messages.success(request, 'Đã tạo tài khoản quản trị. Đăng nhập bằng tên và mật khẩu vừa đặt.')
        return redirect('login')

    def _render(self, request, form):
        return render(request, self.template_name, {
            'form': form,
            'password_help': password_validators_help_text_html(),
        })
