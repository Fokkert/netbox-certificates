"""Logical membership follows verified local issuer evidence; never creates CAs."""
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from ..models import Certificate


def _issuers():
    for candidate in Certificate.objects.filter(is_ca=True, authority__isnull=False).only("material", "authority_id"):
        try:
            yield candidate.pk, candidate.authority_id, x509.load_pem_x509_certificate(candidate.material.encode("ascii"))
        except (ValueError, TypeError, UnsupportedAlgorithm):
            continue


def sync_certificate_authority(certificate, issuers=None):
    if certificate.authority_id and certificate.authority_assignment == "manual":
        return certificate.authority
    authorities = set()
    try:
        child = x509.load_pem_x509_certificate(certificate.material.encode("ascii"))
        for pk, authority_id, issuer in (_issuers() if issuers is None else issuers):
            if pk == certificate.pk:
                continue
            try:
                child.verify_directly_issued_by(issuer)
                authorities.add(authority_id)
            except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
                continue
    except ValueError:
        pass
    selected = next(iter(authorities)) if len(authorities) == 1 else None
    if certificate.authority_id != selected or certificate.authority_assignment != "automatic":
        Certificate.objects.filter(pk=certificate.pk).update(authority_id=selected, authority_assignment="automatic")
    certificate.authority_id = selected
    certificate.authority_assignment = "automatic"
    return certificate.authority if selected else None


def sync_all_certificate_authorities(*, remove_stale=False, certificates=None):
    if certificates is None:
        certificates = Certificate.objects.select_related("authority").iterator(chunk_size=200)
    issuers = list(_issuers())
    for certificate in certificates:
        sync_certificate_authority(certificate, issuers)
