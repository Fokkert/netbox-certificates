"""Synchronize cryptographic relationships with permission-scoped object links."""
from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver

from .models import ArtifactLink
from .operational_models import ObjectLink


@receiver(post_save, sender=ObjectLink)
def relationship_event(sender, instance, **kwargs):
    if not kwargs.get("raw"):
        from .services.events import emit
        from netbox.context import current_request
        request = current_request.get()
        user = getattr(request, "user", None)
        emit("relationship_changed", instance, user=user if getattr(user, "is_authenticated", False) else None)


def _link_values(instance):
    automatic = instance.origin != "manual"
    enabled = instance.active
    if not automatic and instance.relation in {"key_match", "csr_match", "issuer", "bundle_member", "supersedes"}:
        # A manually created link cannot establish a cryptographic match.
        automatic, enabled = True, False
    return {
        "source_type": instance.source_type,
        "source_object_id": instance.source_id,
        "target_type": instance.target_type,
        "target_object_id": instance.target_id,
        "relationship": instance.relation,
        "label": instance.note[:160],
        "enabled": enabled,
        "automatic": automatic,
    }


@receiver(post_save, sender=ArtifactLink)
def mirror_artifact_link(sender, instance, **kwargs):
    if kwargs.get("raw"):
        return
    values = _link_values(instance)

    ObjectLink.objects.update_or_create(
        source_type=values["source_type"],
        source_object_id=values["source_object_id"],
        target_type=values["target_type"],
        target_object_id=values["target_object_id"],
        relationship=values["relationship"],
        defaults={
            "label": values["label"],
            "enabled": values["enabled"],
            "automatic": values["automatic"],
            "description": (
                "Automatic cryptographic relationship mirrored from the internal reconciliation engine."
                if values["automatic"]
                else "Manual artifact relationship."
            ),
        },
    )


@receiver(post_delete, sender=ArtifactLink)
def remove_mirrored_artifact_link(sender, instance, **kwargs):
    values = _link_values(instance)
    ObjectLink.objects.filter(
        source_type=values["source_type"],
        source_object_id=values["source_object_id"],
        target_type=values["target_type"],
        target_object_id=values["target_object_id"],
        relationship=values["relationship"],
    ).delete()
