from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("netbox_certificate_manager", "0003_alertchannel_retry_attempts_and_more")]
    operations = [
        migrations.AddField(model_name="bundle", name="monitoring_overrides", field=models.JSONField(default=dict, blank=True)),
        migrations.AddField(model_name="bundle", name="notification_overrides", field=models.JSONField(default=dict, blank=True)),
    ]
