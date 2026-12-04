from netbox_certificate_manager.models import Certificate, CSR, PrivateKey
from .encryption import encrypt_private_key
from .linker import ensure_automatic_bundle, link_matching_artifacts, resolve_certificate_parent
from .parser import ArtifactParseError, parse_blob


def apply_certificate(instance: Certificate, data: bytes, filename="", password=None):
    parsed = parse_blob(data, password=password, filename=filename)
    certs = [p for p in parsed if p.kind == "certificate"]
    if len(certs) != 1 or len(parsed) != 1:
        raise ArtifactParseError("Expected exactly one certificate object in this input.")
    p = certs[0]
    instance.name = instance.name or p.name
    instance.source_filename = filename or instance.source_filename
    instance.source_format = p.source_format
    instance.material = p.data.decode("ascii")
    for field, value in p.metadata.items():
        setattr(instance, field, value)
    return instance


def apply_csr(instance: CSR, data: bytes, filename="", password=None):
    parsed = parse_blob(data, password=password, filename=filename)
    csrs = [p for p in parsed if p.kind == "csr"]
    if len(csrs) != 1 or len(parsed) != 1:
        raise ArtifactParseError("Expected exactly one CSR object in this input.")
    p = csrs[0]
    instance.name = instance.name or p.name
    instance.source_filename = filename or instance.source_filename
    instance.source_format = p.source_format
    instance.material = p.data.decode("ascii")
    for field, value in p.metadata.items():
        setattr(instance, field, value)
    return instance


def apply_private_key(instance: PrivateKey, data: bytes, filename="", password=None):
    parsed = parse_blob(data, password=password, filename=filename)
    keys = [p for p in parsed if p.kind == "private_key"]
    if len(keys) != 1 or len(parsed) != 1:
        raise ArtifactParseError("Expected exactly one private key object in this input.")
    p = keys[0]
    instance.name = instance.name or p.name
    instance.source_filename = filename or instance.source_filename
    instance.source_format = p.source_format
    instance.encrypted_material = encrypt_private_key(p.data)
    for field, value in p.metadata.items():
        setattr(instance, field, value)
    return instance


def after_artifact_save(instance, origin=None, user=None):
    from netbox_certificate_manager.choices import LinkOriginChoices
    from .certificate_authorities import sync_all_certificate_authorities
    from django.core.exceptions import PermissionDenied
    from django.db.models import Q
    from netbox.context import current_request
    from ..models import Bundle
    from ..permissions import object_allowed
    from .importing import _check_created_permission
    request=current_request.get()
    user=user or getattr(request,"user",None)
    fp=instance.public_key_fingerprint
    existing=Bundle.objects.filter(Q(certificate__public_key_fingerprint=fp)|Q(private_key__public_key_fingerprint=fp)|Q(csr__public_key_fingerprint=fp))
    previous=set(existing.values_list("pk",flat=True))
    if user is not None:
        for model in (Certificate,PrivateKey,CSR):
            if any(not object_allowed(user,peer) for peer in model.objects.filter(public_key_fingerprint=fp)):
                raise PermissionDenied("Matching material is not visible to your account.")
        if any(not object_allowed(user,bundle,"change") for bundle in existing):
            raise PermissionDenied("Change permission is required for related Bundles.")

    def reconcile(anchor):
        bundle=ensure_automatic_bundle(anchor,origin=origin)
        if bundle is not None and bundle.pk not in previous:
            _check_created_permission(user,bundle)

    origin = origin or LinkOriginChoices.AUTOMATIC
    link_matching_artifacts(instance, origin=origin)
    if isinstance(instance, Certificate):
        resolve_certificate_parent(instance)
        for child in Certificate.objects.exclude(pk=instance.pk).filter(parent_certificate__isnull=True):
            resolve_certificate_parent(child)
        sync_all_certificate_authorities()
    if isinstance(instance, (PrivateKey, CSR)):
        certificates = Certificate.objects.filter(public_key_fingerprint=instance.public_key_fingerprint)
        if certificates.exists():
            for certificate in certificates:
                reconcile(certificate)
            return
    reconcile(instance)
