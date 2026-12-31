"""Conservative local-issuer CRL/OCSP verification. No issuer retrieval."""
from datetime import datetime, timedelta, timezone
import hashlib
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448, padding
from .network import request


class VerificationError(ValueError):
    pass


def signature(key, signature, data, algorithm, parameters=None):
    if algorithm and algorithm.name in {"md5", "sha1"}:
        raise VerificationError("unsupported_signature_algorithm")
    if isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, data, parameters or padding.PKCS1v15(), algorithm)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(signature, data, ec.ECDSA(algorithm))
    elif isinstance(key, dsa.DSAPublicKey):
        key.verify(signature, data, algorithm)
    elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        key.verify(signature, data)
    else:
        raise VerificationError("unsupported_signature_algorithm")


def fresh(this_update, next_update, now, max_age=timedelta(days=7)):
    if this_update is None or next_update is None or this_update > now + timedelta(minutes=5) or next_update <= now or this_update > next_update or now - this_update > max_age:
        raise VerificationError("stale_response")


def verify_issuer(cert, issuer):
    cert.verify_directly_issued_by(issuer)
    try:
        if not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise VerificationError("issuer_not_ca")
    except x509.ExtensionNotFound as exc:
        raise VerificationError("issuer_not_ca") from exc
    try:
        if not issuer.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
            raise VerificationError("issuer_cannot_sign_certificates")
    except x509.ExtensionNotFound:
        pass


def verify_crl(data, cert, issuer, *, now=None, url=None):
    now = now or datetime.now(timezone.utc)
    verify_issuer(cert, issuer)
    crl = x509.load_pem_x509_crl(data) if b"-----BEGIN" in data else x509.load_der_x509_crl(data)
    if crl.issuer != issuer.subject:
        raise VerificationError("issuer_mismatch")
    try:
        ku = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.crl_sign:
            raise VerificationError("issuer_cannot_sign_crl")
    except x509.ExtensionNotFound:
        pass
    # Reject indirect, delta and partitioned CRLs until their scope is implemented.
    for extension in crl.extensions:
        if isinstance(extension.value, (x509.DeltaCRLIndicator, x509.IssuingDistributionPoint)):
            raise VerificationError("unsupported_crl_scope")
        if extension.critical and not isinstance(extension.value, (x509.AuthorityKeyIdentifier, x509.CRLNumber)):
            raise VerificationError("unsupported_critical_extension")
    try:
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        matching = [p for p in points if url in [n.value for n in p.full_name or [] if isinstance(n,x509.UniformResourceIdentifier)]]
        if url and not matching:
            raise VerificationError("distribution_point_mismatch")
        if any(p.reasons or p.crl_issuer or p.relative_name for p in matching):
            raise VerificationError("unsupported_crl_scope")
    except x509.ExtensionNotFound:
        if url:
            raise VerificationError("distribution_point_missing")
    signature(issuer.public_key(), crl.signature, crl.tbs_certlist_bytes, crl.signature_hash_algorithm, crl.signature_algorithm_parameters)
    fresh(crl.last_update_utc, crl.next_update_utc, now)
    entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    evidence = {"this_update": crl.last_update_utc.isoformat(), "next_update": crl.next_update_utc.isoformat()}
    if entry:
        if any(e.critical for e in entry.extensions):
            raise VerificationError("unsupported_critical_entry_extension")
        evidence["revoked_at"] = entry.revocation_date_utc.isoformat()
        try:
            reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
            if reason == "remove_from_crl":
                raise VerificationError("unsupported_revocation_transition")
            evidence["reason"] = reason
        except x509.ExtensionNotFound:
            pass
    return ("revoked" if entry else "good"), evidence


def verify_ocsp(data, cert, issuer, *, now=None):
    now = now or datetime.now(timezone.utc)
    verify_issuer(cert, issuer)
    response = ocsp.load_der_ocsp_response(data)
    if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise VerificationError("ocsp_unsuccessful")
    singles = list(response.responses)
    if len(singles) != 1:
        raise VerificationError("unsupported_ocsp_batch")
    single = singles[0]
    wanted = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, single.hash_algorithm).build()
    if (single.serial_number, single.issuer_name_hash, single.issuer_key_hash) != (wanted.serial_number, wanted.issuer_name_hash, wanted.issuer_key_hash):
        raise VerificationError("ocsp_certid_mismatch")
    fresh(single.this_update_utc, single.next_update_utc, now)
    if response.produced_at_utc > now + timedelta(minutes=5) or response.produced_at_utc < single.this_update_utc - timedelta(minutes=5):
        raise VerificationError("invalid_produced_at")
    if any(e.critical for e in response.extensions) or any(e.critical for e in response.single_extensions):
        raise VerificationError("unsupported_critical_extension")
    signers = []
    candidates = {c.fingerprint(hashes.SHA256()):c for c in [issuer, *response.certificates]}
    for signer in candidates.values():
        if response.responder_name is not None and signer.subject != response.responder_name:
            continue
        if response.responder_key_hash is not None and x509.SubjectKeyIdentifier.from_public_key(signer.public_key()).digest != response.responder_key_hash:
            continue
        if signer.fingerprint(hashes.SHA256()) != issuer.fingerprint(hashes.SHA256()):
            try:
                signer.verify_directly_issued_by(issuer)
                eku = signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if x509.ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
                    continue
            except Exception:
                continue
            try:
                ku = signer.extensions.get_extension_for_class(x509.KeyUsage).value
                if not ku.digital_signature:
                    continue
            except x509.ExtensionNotFound:
                pass
            if not signer.not_valid_before_utc <= now <= signer.not_valid_after_utc:
                continue
        signers.append(signer)
    if len(signers) != 1:
        raise VerificationError("responder_not_authorized")
    signature(signers[0].public_key(), response.signature, response.tbs_response_bytes, response.signature_hash_algorithm, getattr(response,"signature_algorithm_parameters",None))
    evidence = {"this_update": single.this_update_utc.isoformat(), "next_update": single.next_update_utc.isoformat()}
    result = single.certificate_status.name.lower()
    if result == "revoked":
        evidence["revoked_at"] = single.revocation_time_utc.isoformat()
        if single.revocation_reason:
            evidence["reason"] = single.revocation_reason.name
    return result, evidence


class CheckInProgress(Exception):
    pass


def fetch_verified(method, url, cert, issuer):
    """Share validated downloads, with a transaction-scoped lock per cache key."""
    from django.core.cache import cache
    from django.db import connection, transaction
    digest = hashlib.sha256((method + url + issuer.fingerprint(hashes.SHA256()).hex()
                            + (str(cert.serial_number) if method == "ocsp" else "")).encode()).digest()
    key = "ncm:revocation:" + digest.hex()
    def verify(data):
        return verify_crl(data, cert, issuer, url=url) if method == "crl" else verify_ocsp(data, cert, issuer)
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [int.from_bytes(digest[:8], "big", signed=True)])
            if not cursor.fetchone()[0]:
                raise CheckInProgress
        data = cache.get(key)
        if data is not None:
            try:
                return verify(data)
            except Exception:
                cache.delete(key)
        if method == "crl":
            data = request("GET", url)
        else:
            body = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA256()).build().public_bytes(serialization.Encoding.DER)
            data = request("POST", url, body=body, headers={"Content-Type":"application/ocsp-request"})
        result, evidence = verify(data)
        ttl = min(3600, max(0, int((datetime.fromisoformat(evidence["next_update"])-datetime.now(timezone.utc)).total_seconds())))
        if ttl:
            cache.set(key, data, timeout=ttl)
        return result, evidence


def check(certificate, *, actor="system", methods=None):
    from django.db import transaction
    from ..activity import RevocationCheckRecord
    from ..models import Certificate
    from .monitoring_settings import enabled
    from .health import _finding
    from .monitoring_settings import current_settings
    settings = current_settings()
    fallback = methods is None and settings.revocation_strategy.startswith("prefer_")
    if methods is None:
        methods = {"both": ("crl", "ocsp"), "crl": ("crl",), "ocsp": ("ocsp",),
            "prefer_crl": ("crl", "ocsp"), "prefer_ocsp": ("ocsp", "crl")}[settings.revocation_strategy]
    results = []
    # A verified result takes precedence over unavailable or inconclusive methods.
    priority = {"error": 0, "stale": 1, "unknown": 2, "good": 3, "revoked": 4}
    observations = []
    for method in methods:
        if method not in {"crl", "ocsp"}:
            raise ValueError("Unsupported revocation method")
        if not enabled(certificate, method):
            results.append({"method": method, "result": "disabled"})
            continue
        result, evidence, reason = "error", {}, ""
        try:
            if not certificate.parent_certificate_id:
                raise VerificationError("missing_local_issuer")
            cert = x509.load_pem_x509_certificate(certificate.material.encode())
            issuer = x509.load_pem_x509_certificate(certificate.parent_certificate.material.encode())
            urls = certificate.parsed_metadata.get(method + "_urls", [])
            if not urls:
                raise VerificationError("missing_endpoint")
            failure = None
            verified_unknown = None
            for url in list(dict.fromkeys(urls))[:3]:
                try:
                    result,evidence = fetch_verified(method,url,cert,issuer)
                    if result == "unknown":
                        verified_unknown = evidence
                    failure = None
                    if result in {"good", "revoked"}:
                        break
                except CheckInProgress:
                    raise
                except Exception as exc:
                    failure = exc
            if failure is not None:
                if verified_unknown is not None:
                    result, evidence = "unknown", verified_unknown
                else:
                    raise failure
        except CheckInProgress:
            results.append({"method":method,"result":"skipped","reason":"already_running"})
            continue
        except Exception as exc:
            reason = str(exc) if isinstance(exc,VerificationError) else type(exc).__name__
            result = "stale" if reason == "stale_response" else "error"
        observations.append((method, result, reason, evidence))
        results.append({"method": method, "result": result, "reason": reason})
        if fallback and result in {"good", "revoked"}:
            break
    if not observations:
        return results

    from django.contrib.contenttypes.models import ContentType
    from ..operational_models import HealthFinding
    from .health import supersede
    from .events import emit
    # Reconcile the complete attempt once, including fallback methods. Keep
    # individual diagnostics in history even when another method succeeded.
    with transaction.atomic():
        current = Certificate.objects.select_for_update().get(pk=certificate.pk)
        current.revocation_checked_at = datetime.now(timezone.utc)
        method, best, _, evidence = max(observations, key=lambda entry: priority[entry[1]])
        if current.revocation_status != "revoked" or best == "revoked":
            current.revocation_status = best
            if best in {"good", "revoked"}:
                current.revocation_evidence = {"method": method, "result": best, **evidence}
                current.revocation_verified_at = current.revocation_checked_at
            if best == "revoked":
                current.lifecycle = "revoked"
        current.save(update_fields=("lifecycle", "revocation_status", "revocation_evidence",
                                    "revocation_checked_at", "revocation_verified_at"))
        transient = HealthFinding.objects.filter(
            object_type=ContentType.objects.get_for_model(current), object_id=current.pk, category="revocation",
        ).exclude(code="CERT_REVOCATION_REVOKED").exclude(status="resolved")
        if current.revocation_status == "revoked":
            supersede(transient)
        elif best == "good":
            transient.update(status="resolved", resolved_at=current.revocation_checked_at)
        for method, result, reason, evidence in observations:
            RevocationCheckRecord.objects.create(
                certificate_id=current.pk, certificate_name=current.name, method=method,
                result=result, reason=reason, evidence=evidence, actor=actor,
            )
            code = "CERT_REVOCATION_" + result.upper()
            if current.revocation_status not in {"good", "revoked"}:
                supersede(transient.filter(evidence__method=method).exclude(code=code))
            elif result != "revoked":
                continue
            _finding(code, "revocation", "critical" if result == "revoked" else "warning",
                     current, "Certificate revocation: " + result, evidence={"method": method, "reason": reason})
    for _, result, _, _ in observations:
        emit("revocation_checked", current, outcome=result)
    return results
