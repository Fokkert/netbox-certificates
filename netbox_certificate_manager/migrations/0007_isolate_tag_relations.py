from django.db import migrations
from taggit.managers import TaggableManager


class Migration(migrations.Migration):
    dependencies = [("netbox_certificate_manager", "0006_finding_occurrences")]
    operations = [migrations.AlterField(model_name=name, name="tags",
        field=TaggableManager(through="extras.TaggedItem", to="extras.Tag", related_name="+"))
        for name in ("artifactgroup", "artifactlink", "certificate", "privatekey", "csr", "bundle",
                     "certificateauthority", "certificatetemplate", "objectlink", "healthfinding",
                     "alertchannel", "alertrule", "alertevent")]
