# Clear data: lưu bản sao các đối tượng đã xoá để rollback
import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_monitor', '0014_scan_candidates'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='ClearBatch',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, verbose_name='created')),
                ('status', models.CharField(choices=[('cleared', 'Cleared'), ('restored', 'Restored')], default='cleared', max_length=10, verbose_name='status')),
                ('summary', models.JSONField(blank=True, default=dict, verbose_name='summary')),
                ('payload', models.JSONField(blank=True, default=dict, verbose_name='snapshot')),
                ('object_count', models.PositiveIntegerField(default=0, verbose_name='objects')),
                ('restored', models.DateTimeField(blank=True, null=True, verbose_name='restored')),
                ('message', models.TextField(blank=True, verbose_name='message')),
                ('user', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
                ('restored_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'verbose_name': 'clear batch',
                'verbose_name_plural': 'clear batches',
                'ordering': ('-created',),
            },
        ),
    ]
