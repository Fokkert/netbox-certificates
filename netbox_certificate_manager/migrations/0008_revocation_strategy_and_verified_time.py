from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("netbox_certificate_manager", "0007_isolate_tag_relations")]
    operations = [
        migrations.AddField(model_name="certificate", name="revocation_verified_at",
            field=models.DateTimeField(null=True, blank=True, editable=False)),
        migrations.AddField(model_name="alertsettings", name="revocation_strategy",
            field=models.CharField(max_length=16, default="both", choices=[
                ("both", "Both enabled methods"), ("crl", "CRL only"), ("ocsp", "OCSP only"),
                ("prefer_crl", "Prefer CRL, fall back to OCSP"), ("prefer_ocsp", "Prefer OCSP, fall back to CRL")])),
    ]
