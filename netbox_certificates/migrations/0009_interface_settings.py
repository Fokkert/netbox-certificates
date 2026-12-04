from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("netbox_certificates", "0008_revocation_strategy_and_verified_time")]
    operations = [
        migrations.AddField(model_name="alertsettings", name="monitoring_enabled", field=models.BooleanField(default=True)),
        migrations.AddField(model_name="alertsettings", name="revocation_enabled", field=models.BooleanField(default=False)),
        migrations.AddField(model_name="alertsettings", name="network_policy", field=models.JSONField(default=dict, blank=True)),
    ]
