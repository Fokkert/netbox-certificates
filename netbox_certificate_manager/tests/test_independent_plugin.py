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
from ..models_v1 import AlertChannel, AlertSettings, Service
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
                response=self.client.get(reverse("plugins:netbox_certificate_manager:"+route,args=args))
                self.assertEqual(response.status_code,200)
        response=self.client.get("/api/plugins/certificates/certificate-templates/")
        self.assertEqual(response.status_code,200)

    def test_secret_snapshots_do_not_contain_ciphertext(self):
        channel=AlertChannel.objects.create(name="secret",channel_type="mattermost",mattermost_token_encrypted="DO-NOT-LOG")
        self.assertNotIn("DO-NOT-LOG",str(channel.serialize_object()))
        self.imports(self.key_pem())
        key=PrivateKey.objects.get()
        self.assertNotIn("encrypted_material",key.serialize_object())

    def test_disabled_revocation_never_contacts_network(self):
        self.imports(self.certs[0].public_bytes(serialization.Encoding.PEM))
        from ..services.revocation import check
        with patch("netbox_certificate_manager.services.revocation.request") as network:
            self.assertTrue(all(v["result"]=="disabled" for v in check(Certificate.objects.get())))
            network.assert_not_called()

    def test_template_generation_records_template_without_mutating_history(self):
        template=CertificateTemplate.objects.create(name="Example",defaults={"organization":"Example Inc"})
        response=self.client.post(reverse("plugins:netbox_certificate_manager:csr_generate"),{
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
        from ..services.health_v1 import _live_service_findings
        with patch("netbox_certificate_manager.services.endpoint_check.certificate_fingerprint",side_effect=[OSError(),Certificate.objects.get().fingerprint_sha256]) as fetch:
            _live_service_findings(service,AlertSettings.objects.get())
            self.assertEqual(fetch.call_count,2)
        from ..activity import ServiceCheckRecord
        self.assertEqual(set(ServiceCheckRecord.objects.values_list("result",flat=True)),{"failed","match"})


class EvidenceTests(SimpleTestCase):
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
        from ..services.encryption import encrypt_private_key,decrypt_private_key,rotate_ciphertext
        old,new=Fernet.generate_key(),Fernet.generate_key()
        config={"encryption_key":old}
        with patch("netbox_certificate_manager.services.encryption.get_plugin_config",side_effect=lambda app,key:config.get(key)):
            token=encrypt_private_key(b"synthetic secret")
            config.update(encryption_key=new,previous_encryption_keys=[old])
            rotated=rotate_ciphertext(token)
            self.assertEqual(decrypt_private_key(rotated),b"synthetic secret")
            config["previous_encryption_keys"]=[]
            self.assertEqual(decrypt_private_key(rotated),b"synthetic secret")
