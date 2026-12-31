from django.utils import timezone
from netbox_certificates.choices import CertificateStatusChoices


def calculate_certificate_status(valid_from, valid_to, *, now=None):
    if valid_from is None or valid_to is None or valid_from >= valid_to:
        return CertificateStatusChoices.INVALID
    now = now or timezone.now()
    if valid_to <= now:
        return CertificateStatusChoices.EXPIRED
    if valid_from > now:
        return CertificateStatusChoices.NOT_YET_VALID
    return CertificateStatusChoices.ACTIVE


def certificate_validity(certificate, *, now=None):
    from .expiry import alert_trigger_at
    now = now or timezone.now()
    start, end = certificate.valid_from, certificate.valid_to
    if start is None or end is None or start >= end:
        return "invalid"
    if end <= now:
        return "expired"
    if start > now:
        return "not_yet_valid"
    threshold = alert_trigger_at(end, certificate.trigger_unit, certificate.alert_trigger)
    return "expiring_soon" if threshold is not None and threshold <= now else "valid"


def refresh_certificate_statuses(queryset=None):
    from netbox_certificates.models import Certificate

    queryset = queryset if queryset is not None else Certificate.objects.all()
    now = timezone.now()
    from django.db.models import Case, F, Q, Value, When, CharField
    wanted = Case(
        When(Q(valid_from__isnull=True) | Q(valid_to__isnull=True) | Q(valid_from__gte=F("valid_to")),
             then=Value(CertificateStatusChoices.INVALID)),
        When(valid_to__lte=now, then=Value(CertificateStatusChoices.EXPIRED)),
        When(valid_from__gt=now, then=Value(CertificateStatusChoices.NOT_YET_VALID)),
        default=Value(CertificateStatusChoices.ACTIVE), output_field=CharField(),
    )
    return queryset.exclude(status=wanted).update(status=wanted)
