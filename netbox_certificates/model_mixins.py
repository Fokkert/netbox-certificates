from django.db import models
from django.core.exceptions import ValidationError
from netbox.models import PrimaryModel as NetBoxPrimaryModel
from .querysets import PluginQuerySet
from taggit.managers import TaggableManager
from extras.managers import NetBoxTaggableManager


class IsolatedTaggableManager(TaggableManager):
    """Use unique runtime reverse names with a stable taggit migration field."""
    def contribute_to_class(self, cls, name):
        super().contribute_to_class(cls, name)
        if not cls._meta.abstract:
            self.remote_field.related_name = f"ncm_{cls.__name__.lower()}_tagged+"

    def deconstruct(self):
        name, _, args, kwargs = super().deconstruct()
        kwargs.pop("related_name", None)
        return name, "taggit.managers.TaggableManager", args, kwargs


def isolated_tags():
    return IsolatedTaggableManager(through="extras.TaggedItem", to="extras.Tag",
        ordering=("weight", "name"), manager=NetBoxTaggableManager)


class PrimaryModel(NetBoxPrimaryModel):
    """Keep the plugin's owner relationship stable across supported NetBox versions."""
    objects = PluginQuerySet.as_manager()
    owner = models.ForeignKey("users.Owner", on_delete=models.PROTECT,
                              related_name="+", blank=True, null=True)
    # Avoid Tag.<model>_set collisions with other models.
    tags = isolated_tags()

    class Meta:
        abstract = True

OVERRIDES = (("inherit", "Inherit"), ("enabled", "Enabled"), ("disabled", "Disabled"))

class MonitoringModel(models.Model):
    monitoring_overrides = models.JSONField(default=dict, blank=True)
    notification_overrides = models.JSONField(default=dict, blank=True)
    class Meta:
        abstract = True

    def clean(self):
        super().clean()
        from .services.monitoring_settings import CHECKS
        for field in ("monitoring_overrides", "notification_overrides"):
            value = getattr(self, field)
            if not isinstance(value, dict) or set(value) - CHECKS or any(v not in dict(OVERRIDES) for v in value.values()):
                raise ValidationError({field: "Use known check names and inherit, enabled or disabled."})

class RequestedModel(models.Model):
    requested_contact = models.ForeignKey("tenancy.Contact", on_delete=models.SET_NULL, null=True, blank=True, related_name="ncm_%(class)s_requests", verbose_name="Requester (Contact)")
    requested_contact_group = models.ForeignKey("tenancy.ContactGroup", on_delete=models.SET_NULL, null=True, blank=True, related_name="ncm_%(class)s_requests", verbose_name="Requester (Contact Group)")
    class Meta:
        abstract = True


class SecretSafeModel(models.Model):
    class Meta:
        abstract = True

    def serialize_object(self, exclude=None):
        private = {field.name for field in self._meta.fields if any(word in field.name for word in ("encrypted", "password", "secret")) or field.name == "material"}
        return super().serialize_object(exclude=set(exclude or ()) | private)
