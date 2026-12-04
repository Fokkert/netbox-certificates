import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("netbox_certificate_manager", "0004_bundle_monitoring")]
    operations = [migrations.CreateModel(
        name="SettingsAuditRecord",
        fields=[
            ("id",models.BigAutoField(auto_created=True,primary_key=True,serialize=False,verbose_name="ID")),
            ("created",models.DateTimeField(default=django.utils.timezone.now,db_index=True)),
            ("actor",models.CharField(max_length=150,default="system")),
            ("changed_fields",models.JSONField(default=list)),
            ("result",models.CharField(max_length=16,default="success")),
        ],options={"ordering":("-created","-pk"),"default_permissions":()},
    )]
