"""Independent schema, new inventory, crypto evidence and secret isolation."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth import get_user_model
from django.test import TestCase, SimpleTestCase
from django.urls import reverse
from ..models import Certificate, CertificateAuthority, CertificateTemplate, PrivateKey, Bundle, CSR
from ..operational_models import AlertChannel, AlertSettings, Service
from ..services.unified_import import UploadItem, import_objects
from ..services.monitoring_settings import effective
from ..services.revocation import verify_crl, VerificationError


def fixtures():
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"Synthetic CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(100).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(key,hashes.SHA256()))
    leaf_key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    certs = []
    for serial in (101,102):
        certs.append((x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"app.example.test")]))
            .issuer_name(name).public_key(leaf_key.public_key()).serial_number(serial)
            .not_valid_before(now-timedelta(hours=1)).not_valid_after(now+timedelta(days=serial))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier("https://ca.example.test/crl")],relative_name=None,reasons=None,crl_issuer=None)]),critical=False)
            .sign(key,hashes.SHA256())))
    return now,key,ca,leaf_key,certs


class IndependentPluginTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user=get_user_model().objects.create_superuser(username="new-plugin-admin",password="test-only")
        cls.now,cls.ca_key,cls.ca,cls.key,cls.certs=fixtures()

    def setUp(self):
        self.client.force_login(self.user)

    def imports(self, *materials):
        return import_objects(uploads=[UploadItem("synthetic.pem",b"\n".join(materials))],allowed_kinds={"certificate","private_key","csr"},user=self.user,import_chain=True)

    def key_pem(self):
        return self.key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())

    def test_revocation_settings_use_native_checkboxes(self):
        url=reverse("plugins:netbox_certificates:settings_category",kwargs={"category":"revocation"})
        self.assertContains(self.client.get(url),"Monitor CRL by default")
        response=self.client.post(url,{"revocation_strategy":"prefer_crl","revocation_scope":"valid",
            "revocation_interval_hours":24,"revocation_enabled":"on","crl":"on","notify_crl":"on"})
        self.assertEqual(response.status_code,302)
        settings=AlertSettings.objects.get()
        self.assertTrue(settings.revocation_enabled)
        self.assertEqual(settings.monitoring_defaults,{"crl":True,"notify_crl":True,"ocsp":False,"notify_ocsp":False})

    def test_revocation_preferred_method_fallback_and_last_verified_time(self):
        from ..services.revocation import check
        self.imports(self.ca.public_bytes(serialization.Encoding.PEM),self.certs[0].public_bytes(serialization.Encoding.PEM))
        cert=Certificate.objects.get(is_ca=False)
        cert.parsed_metadata["ocsp_urls"]=["https://ca.example.test/ocsp"]
        cert.save()
        settings=AlertSettings.objects.create(revocation_strategy="prefer_crl")
        with patch("netbox_certificates.services.monitoring_settings.enabled",return_value=True), patch("netbox_certificates.services.revocation.fetch_verified") as fetch:
            fetch.return_value=("good",{"next_update":(self.now+timedelta(days=1)).isoformat()})
            self.assertEqual(len(check(cert)),1)
            self.assertEqual(fetch.call_count,1)
            fetch.reset_mock()
            fetch.side_effect=[VerificationError("invalid_signature"), ("good",{"method":"ocsp"})]
            self.assertEqual([r["result"] for r in check(cert)],["error","good"])
            cert.refresh_from_db()
            verified=cert.revocation_verified_at
            self.assertIsNotNone(verified)
            fetch.side_effect=VerificationError("stale_response")
            check(cert)
            cert.refresh_from_db()
            self.assertEqual(cert.revocation_verified_at,verified)
            self.assertEqual(cert.revocation_evidence["result"],"good")
            settings.revocation_strategy="ocsp"
            settings.save()
            fetch.reset_mock()
            self.assertEqual([r["method"] for r in check(cert)],["ocsp"])
            self.assertEqual(fetch.call_args.args[0],"ocsp")

    def test_shared_key_keeps_both_certificate_bundles(self):
        self.imports(self.key_pem(),self.certs[0].public_bytes(serialization.Encoding.PEM))
        first=Bundle.objects.get()
        original=first.certificate_id
        self.imports(self.certs[1].public_bytes(serialization.Encoding.PEM))
        first.refresh_from_db()
        self.assertEqual(first.certificate_id,original)
        self.assertEqual(Bundle.objects.count(),2)
        self.assertEqual(PrivateKey.objects.count(),1)
        self.imports(self.certs[0].public_bytes(serialization.Encoding.PEM),self.certs[1].public_bytes(serialization.Encoding.PEM))
        self.assertEqual(Bundle.objects.count(),2)

    def test_ca_is_manual_and_survives_reconciliation(self):
        a=CertificateAuthority.objects.create(name="Operations",issuer_dn="CN=same")
        CertificateAuthority.objects.create(name="Other",issuer_dn="CN=same")
        self.imports(self.ca.public_bytes(serialization.Encoding.PEM),self.certs[0].public_bytes(serialization.Encoding.PEM))
        self.assertEqual(CertificateAuthority.objects.count(),2)
        root=Certificate.objects.get(is_ca=True)
        root.authority=a
        root.authority_assignment="manual"
        root.save()
        from ..services.certificate_authorities import sync_all_certificate_authorities
        sync_all_certificate_authorities()
        self.assertEqual(Certificate.objects.get(is_ca=False).authority_id,a.pk)
        root.delete()
        self.assertTrue(CertificateAuthority.objects.filter(pk=a.pk).exists())

    def test_new_native_pages_and_api(self):
        authority=CertificateAuthority.objects.create(name="Internal CA")
        template=CertificateTemplate.objects.create(name="Web TLS",defaults={"organization":"Example"})
        for route,args in (("certificateauthority_list",[]),("certificateauthority",[authority.pk]),("certificateauthority_add",[]),("certificateauthority_certificates",[authority.pk]),("certificatetemplate_list",[]),("certificatetemplate",[template.pk]),("certificatetemplate_csrs",[template.pk]),("settings",[]),("service_history",[]),("revocation_history",[]),("key_history",[])):
            with self.subTest(route=route):
                response=self.client.get(reverse("plugins:netbox_certificates:"+route,args=args))
                self.assertEqual(response.status_code,200)
        response=self.client.get("/api/plugins/certificates/certificate-templates/")
        self.assertEqual(response.status_code,200)

    def test_secret_snapshots_do_not_contain_ciphertext(self):
        channel=AlertChannel.objects.create(name="secret",channel_type="mattermost",mattermost_token_encrypted="DO-NOT-LOG")
        self.assertNotIn("DO-NOT-LOG",str(channel.serialize_object()))
        self.imports(self.key_pem())
        key=PrivateKey.objects.get()
        self.assertNotIn("encrypted_material",key.serialize_object())

    def test_settings_audit_records_field_names_without_values(self):
        from ..activity import SettingsAuditRecord
        config=AlertSettings.objects.filter(pk=1).first() or AlertSettings()
        config.notifications_enabled=False
        config.save()
        record=SettingsAuditRecord.objects.first()
        self.assertIn("notifications_enabled",record.changed_fields)
        self.assertEqual(record.result,"success")
        response=self.client.get(reverse("plugins:netbox_certificates:settings_history"))
        self.assertEqual(response.status_code,200)

    def test_native_channel_action_queues_only_allowed_scalars(self):
        from ..event_rules import EventRuleAction
        if EventRuleAction is None:
            self.skipTest("Host supports built-in event actions; plugin action registry is unavailable")
        from ..event_rules import CertificateChannelAction
        channel=AlertChannel.objects.create(name="native",channel_type="webhook",enabled=False)
        with patch("django_rq.get_queue") as queue:
            CertificateChannelAction().enqueue(event_rule=None,action_object=channel,
                event_context={"event_type":"ncm_csr_generated","object_type":"csr","object_id":3},
                action_data={"display":"Example","material":"PRIVATE KEY","password":"DO-NOT-QUEUE"})
            args=queue.return_value.enqueue.call_args.args
        self.assertNotIn("PRIVATE KEY",str(args))
        self.assertNotIn("DO-NOT-QUEUE",str(args))

    def test_inventory_tabs_and_selectors_render(self):
        self.imports(self.key_pem(),self.certs[0].public_bytes(serialization.Encoding.PEM))
        cert=Certificate.objects.get()
        from ..object_tabs import INVENTORY
        for parent_name,(model,_,_) in INVENTORY.items():
            obj=model.objects.first()
            if obj is None:
                continue
            for child_name,(_,_,relation) in INVENTORY.items():
                if child_name == parent_name:
                    continue
                with self.subTest(parent=parent_name,relation=relation):
                    response=self.client.get(reverse("plugins:netbox_certificates:"+parent_name+"_"+relation,args=[obj.pk]))
                    self.assertEqual(response.status_code,200)
        for suffix in ("", "_advanced", "_monitoring", "_links", "_edit"):
            response=self.client.get(reverse("plugins:netbox_certificates:certificate"+suffix,args=[cert.pk]))
            self.assertEqual(response.status_code,200)
        self.assertContains(response,"Requested (Contact)")
        self.assertEqual(self.client.get(reverse("plugins:netbox_certificates:csr_generate")).status_code,200)
        url=reverse("plugins:netbox_certificates:certificate_monitoring",args=[cert.pk])
        response=self.client.post(url,{"reset":"inherit"})
        self.assertEqual(response.status_code,302)
        cert.refresh_from_db()
        self.assertEqual(cert.monitoring_overrides,{})
        self.assertEqual(cert.notification_overrides,{})

    def test_operational_event_is_committed_and_contains_no_material(self):
        from ..services.events import emit
        self.imports(self.key_pem())
        obj=PrivateKey.objects.get()
        with patch("extras.events.flush_events") as flush:
            with self.captureOnCommitCallbacks(execute=True):
                emit("material_accessed",obj,user=self.user)
                flush.assert_not_called()
            event=flush.call_args.args[0][0]
        self.assertEqual(event["event_type"],"ncm_material_accessed")
        self.assertNotIn("request",event)
        self.assertNotIn(bytes(obj.encrypted_material).decode(),str(event))
        self.assertNotIn("PRIVATE KEY",str(event))

    def test_group_descendants_use_one_query(self):
        from ..models import ArtifactGroup
        root=ArtifactGroup.objects.create(name="root")
        child=ArtifactGroup.objects.create(name="child",parent=root)
        leaf=ArtifactGroup.objects.create(name="leaf",parent=child)
        with self.assertNumQueries(1):
            self.assertEqual(set(root.descendant_ids()),{child.pk,leaf.pk})

    def test_native_event_request_is_removed_before_queue_serialization(self):
        from netbox.context import events_queue
        from ..middleware import sanitize_event_requests
        from core.models import ObjectType
        event={"object_type":ObjectType.objects.get_for_model(PrivateKey),
               "request":SimpleNamespace(POST={"material":"PRIVATE KEY"}),"data":{"id":1}}
        token=events_queue.set({"privatekey:1":event})
        try:
            sanitize_event_requests()
            self.assertNotIn("request",event)
            self.assertEqual(event["data"],{"id":1})
        finally:
            events_queue.reset(token)

    def test_revocation_cache_reuses_validated_crl(self):
        from ..services.revocation import fetch_verified
        data=(x509.CertificateRevocationListBuilder().issuer_name(self.ca.subject)
              .last_update(self.now-timedelta(minutes=1)).next_update(self.now+timedelta(hours=1))
              .sign(self.ca_key,hashes.SHA256()).public_bytes(serialization.Encoding.DER))
        with patch("netbox_certificates.services.revocation.request",return_value=data) as fetch:
            for cert in self.certs:
                self.assertEqual(fetch_verified("crl","https://ca.example.test/crl",cert,self.ca)[0],"good")
            self.assertEqual(fetch.call_count,1)

    def test_revoked_evidence_survives_later_good_response(self):
        self.imports(self.ca.public_bytes(serialization.Encoding.PEM),self.certs[0].public_bytes(serialization.Encoding.PEM))
        cert=Certificate.objects.get(is_ca=False)
        cert.monitoring_overrides={"crl":"enabled"}
        cert.save()
        from ..services.revocation import check
        evidence={"this_update":self.now.isoformat(),"next_update":(self.now+timedelta(hours=1)).isoformat()}
        AlertSettings.objects.update_or_create(pk=1, defaults={"revocation_enabled": True})
        with self.subTest("UI revocation switch enabled"):
            with patch("netbox_certificates.services.revocation.fetch_verified",return_value=("revoked",evidence)):
                check(cert,methods=("crl",))
            with patch("netbox_certificates.services.revocation.fetch_verified",return_value=("good",evidence)):
                check(cert,methods=("crl",))
        cert.refresh_from_db()
        self.assertEqual((cert.lifecycle,cert.revocation_status),("revoked","revoked"))
        self.assertEqual(cert.revocation_evidence["result"],"revoked")
        from ..operational_models import HealthFinding
        self.assertTrue(HealthFinding.objects.filter(code="CERT_REVOCATION_REVOKED",status="active").exists())

    def test_disabled_revocation_never_contacts_network(self):
        self.imports(self.certs[0].public_bytes(serialization.Encoding.PEM))
        from ..services.revocation import check
        with patch("netbox_certificates.services.revocation.request") as network:
            self.assertTrue(all(v["result"]=="disabled" for v in check(Certificate.objects.get())))
            network.assert_not_called()

    def test_template_generation_records_template_without_mutating_history(self):
        template=CertificateTemplate.objects.create(name="Example",defaults={"organization":"Example Inc"})
        response=self.client.post(reverse("plugins:netbox_certificates:csr_generate"),{
            "template":template.pk,"common_name":"app.example.test","key_algorithm":"rsa","rsa_bits":"2048","ec_curve":"secp256r1","signature_hash":"sha256","rsa_signature":"pkcs1v15","sans":"DNS:app.example.test"})
        self.assertEqual(response.status_code,302)
        csr=CSR.objects.get()
        self.assertEqual(csr.template_id,template.pk)
        self.assertIn("Example Inc",csr.subject)
        template.defaults={"organization":"Changed"};template.save()
        csr.refresh_from_db()
        self.assertIn("Example Inc",csr.subject)

    def test_multi_url_checks_are_independent(self):
        self.imports(self.certs[0].public_bytes(serialization.Encoding.PEM))
        AlertSettings.objects.create(service_checks_enabled=True,monitoring_defaults={"service":True})
        service=Service.objects.create(name="Web",hostname="first.example.test",port=443,protocol="https",primary_url="https://first.example.test",additional_urls=["https://second.example.test"],certificate_check_enabled=True,check_additional_urls=True)
        service.certificates.add(Certificate.objects.get())
        from ..services.health import _live_service_findings
        with patch("netbox_certificates.services.endpoint_check.certificate_fingerprint",side_effect=[OSError(),Certificate.objects.get().fingerprint_sha256]) as fetch:
            _live_service_findings(service,AlertSettings.objects.get())
            self.assertEqual(fetch.call_count,2)
        from ..activity import ServiceCheckRecord
        self.assertEqual(set(ServiceCheckRecord.objects.values_list("result",flat=True)),{"failed","match"})


class EvidenceTests(SimpleTestCase):
    def test_outbound_deadline_stops_a_trickling_http_response(self):
        import socketserver
        import threading
        import time
        import urllib3
        from ..services.network import request
        class Trickle(socketserver.BaseRequestHandler):
            def handle(self):
                received = self.request.recv(4096)
                if b" /fast " in received:
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    return
                try:
                    for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b"x"*100:
                        self.request.sendall(bytes([byte]))
                        time.sleep(0.03)
                except OSError:
                    pass
        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
        with Server(("127.0.0.1", 0), Trickle) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch("netbox_certificates.services.network.policy", return_value={"allowed_cidrs":["127.0.0.1/32"]}):
                    self.assertEqual(request("GET", f"http://127.0.0.1:{server.server_address[1]}/fast", timeout=2), b"ok")
                    start = time.monotonic()
                    with self.assertRaises((OSError, urllib3.exceptions.HTTPError)):
                        request("GET", f"http://127.0.0.1:{server.server_address[1]}/", timeout=0.25)
                    self.assertGreaterEqual(time.monotonic()-start, 0.15)
                    self.assertLess(time.monotonic()-start, 2)
            finally:
                server.shutdown()

    def test_ocsp_delegated_signer_requires_authorization_and_current_validity(self):
        from cryptography.x509 import ocsp
        from ..services.revocation import verify_ocsp
        now, issuer_key, issuer, _, certs = fixtures()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for authorized, expired in ((True, False), (False, False), (True, True)):
            builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Responder")]))
                .issuer_name(issuer.subject).public_key(key.public_key()).serial_number(300)
                .not_valid_before(now-timedelta(days=2)).not_valid_after(now+timedelta(days=-1 if expired else 1)))
            if authorized:
                builder = builder.add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.OCSP_SIGNING]), critical=True)
            signer = builder.sign(issuer_key, hashes.SHA256())
            response = (ocsp.OCSPResponseBuilder().add_response(cert=certs[0], issuer=issuer, algorithm=hashes.SHA256(),
                cert_status=ocsp.OCSPCertStatus.GOOD, this_update=now-timedelta(minutes=1), next_update=now+timedelta(hours=1),
                revocation_time=None, revocation_reason=None).responder_id(ocsp.OCSPResponderEncoding.HASH, signer)
                .certificates([signer]).sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
            with self.subTest(authorized=authorized, expired=expired):
                if authorized and not expired:
                    self.assertEqual(verify_ocsp(response, certs[0], issuer, now=now)[0], "good")
                else:
                    with self.assertRaises(VerificationError):
                        verify_ocsp(response, certs[0], issuer, now=now)

    def test_delivery_retry_classifies_temporary_and_permanent_failures(self):
        from unittest.mock import Mock
        from ..services.delivery import deliver_with_retries
        from ..services.network import DestinationResponseError, DestinationDenied
        channel=SimpleNamespace(retry_attempts=3,retry_backoff_seconds=1)
        for error,retries in ((DestinationResponseError(503),True),(DestinationResponseError(401),False),(DestinationDenied("blocked"),False)):
            deliver=Mock(side_effect=[error,None])
            with patch("netbox_certificates.services.delivery.time.sleep") as sleep:
                attempts,result=deliver_with_retries(deliver,channel,None,None)
                self.assertEqual(attempts,2 if retries else 1)
                self.assertEqual(result,None if retries else type(error).__name__)
                self.assertEqual(sleep.call_count,1 if retries else 0)

    def test_ocsp_good_revoked_unknown_stale_and_wrong_certificate(self):
        from cryptography.x509 import ocsp
        from ..services.revocation import verify_ocsp
        now,key,ca,_,certs=fixtures()
        for status in ocsp.OCSPCertStatus:
            response=(ocsp.OCSPResponseBuilder().add_response(
                cert=certs[0],issuer=ca,algorithm=hashes.SHA256(),cert_status=status,
                this_update=now-timedelta(minutes=1),next_update=now+timedelta(hours=1),
                revocation_time=now-timedelta(minutes=2) if status == ocsp.OCSPCertStatus.REVOKED else None,
                revocation_reason=None).responder_id(ocsp.OCSPResponderEncoding.HASH,ca)
                .sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.DER))
            with self.subTest(status=status):
                self.assertEqual(verify_ocsp(response,certs[0],ca,now=now)[0],status.name.lower())
                with self.assertRaises(VerificationError):
                    verify_ocsp(response,certs[1],ca,now=now)
                with self.assertRaises(VerificationError):
                    verify_ocsp(response,certs[0],ca,now=now+timedelta(days=1))

    def test_all_inheritance_combinations(self):
        for master in (False,True):
            for default in (False,True):
                for override in ("inherit","enabled","disabled"):
                    with self.subTest(master=master,default=default,override=override):
                        self.assertEqual(effective(master=master,default=default,override=override),master and (default if override=="inherit" else override=="enabled"))

    def test_crl_good_revoked_stale_and_wrong_signer(self):
        now,key,ca,_,certs=fixtures()
        builder=x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now-timedelta(minutes=1)).next_update(now+timedelta(hours=1))
        crl=builder.sign(key,hashes.SHA256())
        self.assertEqual(verify_crl(crl.public_bytes(serialization.Encoding.DER),certs[0],ca,now=now)[0],"good")
        entry=x509.RevokedCertificateBuilder().serial_number(certs[0].serial_number).revocation_date(now-timedelta(minutes=2)).build()
        revoked=builder.add_revoked_certificate(entry).sign(key,hashes.SHA256())
        self.assertEqual(verify_crl(revoked.public_bytes(serialization.Encoding.DER),certs[0],ca,now=now)[0],"revoked")
        with self.assertRaises(VerificationError):
            verify_crl(crl.public_bytes(serialization.Encoding.DER),certs[0],ca,now=now+timedelta(days=1))
        wrong=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        from cryptography.exceptions import InvalidSignature
        with self.assertRaises(InvalidSignature):
            verify_crl(builder.sign(wrong,hashes.SHA256()).public_bytes(serialization.Encoding.DER),certs[0],ca,now=now)

    def test_network_checks_all_answers_and_metadata_addresses(self):
        from ..services.network import addresses,DestinationDenied
        with patch("socket.getaddrinfo",return_value=[(2,1,6,"",("93.184.216.34",443)),(2,1,6,"",("169.254.169.254",443))]):
            with self.assertRaises(DestinationDenied):
                addresses("example.test",443,rules={})

    def test_mattermost_attachment_escapes_mentions(self):
        from ..services.mattermost import payload
        channel=SimpleNamespace(mattermost_channel_id="a"*26,mattermost_mentions="")
        result=payload(channel,{"finding":{"summary":"@channel <unsafe>","severity":"critical"},"object":{"display":"web"}})
        self.assertEqual(result["message"],"")
        self.assertNotIn("@channel",str(result))
        self.assertTrue(result["props"]["attachments"])

    def test_rotation_retains_old_decryptability(self):
        from ..services.encryption import encrypt_private_key,decrypt_private_key,rotate_ciphertext,rotation_keys
        old,new=Fernet.generate_key(),Fernet.generate_key()
        config={"encryption_key":old}
        with patch("netbox_certificates.services.encryption.get_plugin_config",side_effect=lambda app,key:config.get(key)):
            token=encrypt_private_key(b"synthetic secret")
            config.update(encryption_key=new)
            context_token = rotation_keys.set([old])
            try:
                rotated=rotate_ciphertext(token)
            finally:
                rotation_keys.reset(context_token)
            self.assertEqual(decrypt_private_key(rotated),b"synthetic secret")
            self.assertEqual(decrypt_private_key(rotated),b"synthetic secret")
