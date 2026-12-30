# Certificate requirements

Enable **Run extended checks** and open **Check defaults and extended requirements**. Configure minimum RSA size, maximum validity, subject alternative names, wildcard handling and key reuse under **Administration → Settings → Monitoring & expiration**. A requirement violation produces a finding. Review the evidence before renewing a certificate or changing an exception.

Certificate templates supply CSR defaults. Issuance and trust decisions remain with the certificate authority and the relying application. See [monitoring preferences](PREFERENCES.md) for per-object controls.
