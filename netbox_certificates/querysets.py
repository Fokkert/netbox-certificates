"""Apply endpoint visibility to generic relationships and their findings."""
from django.contrib.contenttypes.models import ContentType
from django.db.models import Q
from utilities.querysets import RestrictedQuerySet

from .permissions import can_access_plugin


class PluginQuerySet(RestrictedQuerySet):
    def restrict(self, user, action="view"):
        if not can_access_plugin(user):
            return self.none()
        return super().restrict(user, action)


class EndpointRestrictedQuerySet(PluginQuerySet):
    def restrict(self, user, action="view"):
        queryset = super().restrict(user, action)
        if getattr(user, "is_superuser", False):
            return queryset
        pairs = (("source_type", "source_object_id"), ("target_type", "target_object_id")) if self.model._meta.model_name == "objectlink" else (("object_type", "object_id"), ("related_type", "related_object_id"))
        for type_field, id_field in pairs:
            allowed = Q(**{type_field: None}) if self.model._meta.get_field(type_field).null else Q(pk__in=[])
            for content_type in ContentType.objects.filter(pk__in=queryset.values(type_field)):
                model = content_type.model_class()
                if model is None or not user.has_perm(f"{model._meta.app_label}.view_{model._meta.model_name}"):
                    continue
                objects = model.objects.all()
                if isinstance(objects, RestrictedQuerySet):
                    # Check native object permissions without recursively following generic links.
                    objects = RestrictedQuerySet.restrict(objects, user, "view")
                allowed |= Q(**{type_field: content_type.pk, id_field + "__in": objects.values("pk")})
            queryset = queryset.filter(allowed)
        return queryset


class AlertEventQuerySet(PluginQuerySet):
    """Delivery records contain snapshots of their related objects."""

    def restrict(self, user, action="view"):
        queryset = super().restrict(user, action)
        if getattr(user, "is_superuser", False):
            return queryset
        for field in ("rule", "channel", "finding"):
            model = self.model._meta.get_field(field).related_model
            visible = model.objects.restrict(user, "view").values("pk")
            queryset = queryset.filter(
                Q(**{field + "_id__isnull": True}) | Q(**{field + "_id__in": visible})
            )
        return queryset
