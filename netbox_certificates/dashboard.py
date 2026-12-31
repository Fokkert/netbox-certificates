from datetime import timedelta

from django import forms
from django.template.loader import render_to_string
from django.utils import timezone
from extras.dashboard.utils import register_widget
from extras.dashboard.widgets import DashboardWidget, WidgetConfigForm

from .constants import EXPIRY_CRITICAL_DAYS
from .models import Certificate
from .permissions import can_access_plugin

DEFAULT_DAYS_REMAINING = 30


@register_widget
class CertificateExpirationWidget(DashboardWidget):
    default_title = "Certificate Expiration"
    description = "Show certificate expiration warnings from NetBox Certificates."
    width = 5
    height = 4
    default_config = {"days_remaining": DEFAULT_DAYS_REMAINING}

    class ConfigForm(WidgetConfigForm):
        days_remaining = forms.IntegerField(
            label="Days remaining", initial=DEFAULT_DAYS_REMAINING, min_value=1, max_value=36500,
            help_text="List certificates with less than this many days until expiration.",
        )

    def render(self, request):
        if not can_access_plugin(request.user) or not request.user.has_perm("netbox_certificates.view_certificate"):
            return ""
        form = self.ConfigForm(self.config)
        days = form.cleaned_data["days_remaining"] if form.is_valid() else self.default_config["days_remaining"]
        now = timezone.now()
        qs = Certificate.objects.restrict(request.user, "view")
        upcoming = list(
            qs.filter(valid_to__gt=now, valid_to__lt=now + timedelta(days=days))
            .only("name", "valid_from", "valid_to").order_by("valid_to", "name")
        )
        critical = sum(cert.valid_to <= now + timedelta(days=EXPIRY_CRITICAL_DAYS) for cert in upcoming)
        counts = {
            "critical": critical,
            "warning": len(upcoming) - critical,
            "expired": qs.filter(valid_to__lte=now).count(),
        }
        return render_to_string("netbox_certificates/dashboard_widget.html", {
            "counts": counts, "upcoming": upcoming, "days_remaining": days,
        })
