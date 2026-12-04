from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("netbox_certificate_manager", "0005_settings_audit")]
    operations = [migrations.AddField(
        model_name="healthfinding", name="occurrence_count",
        field=models.PositiveBigIntegerField(default=1, editable=False),
    )]
