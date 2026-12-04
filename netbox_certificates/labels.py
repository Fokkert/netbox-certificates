"""Display labels only; API identifiers and user-supplied names stay unchanged."""
import re


_ACRONYMS = re.compile(
    r"\b(csrs?|ssl|tls|urls?|uris?|cas?|smtp|starttls|sni|sans?|rsa|ecdsa|eddsa|"
    r"cidrs?|ocsp|crl|eku|ku|oid|pkcs12|pkcs7|pkcs8|ec|pem|der|pfx|pkcs|json|api|http|https|dns|ip|fqdn|sha256|sha1|cn|ou|"
    r"zip|tar|rar|id|ids)\b", re.IGNORECASE,
)


def display_label(value):
    value = str(value).replace("Requested Contact Group", "Requester (Contact Group)").replace("Requested Contact", "Requester (Contact)").replace("Requested contact group", "Requester (Contact Group)").replace("Requested contact", "Requester (Contact)")
    return _ACRONYMS.sub(
        lambda match: {"csrs": "CSRs", "cidrs": "CIDRs", "urls": "URLs", "uris": "URIs", "sans": "SANs", "cas": "CAs", "ids": "IDs"}.get(match.group().lower(), match.group().upper()), str(value),
    )


class AcronymFormMixin:
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        model = getattr(getattr(self, "Meta", None), "model", None) or getattr(self, "model", None)
        if "groups" in self.fields and hasattr(self.fields["groups"], "queryset") and model is not None and model._meta.model_name in {"certificate", "privatekey", "csr", "bundle", "service"}:
            self.fields["groups"].queryset = self.fields["groups"].queryset.filter(group_type__in=(model._meta.model_name, "mixed"))
        self._configure_fields()
        for name, field in self.fields.items():
            field.label = display_label(field.label or ("Search" if name == "q" else name.replace("_", " ").capitalize()))


    def _configure_fields(self):
        from .structured_forms import configure_fields
        configure_fields(self)


class AcronymTableMixin:
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for column in self.columns:
            column.column.verbose_name = display_label(column.verbose_name)
