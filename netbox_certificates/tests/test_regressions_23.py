from datetime import timedelta
from unittest.mock import patch
import smtplib
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from ..models import Certificate, CSR, PrivateKey
from ..operational_models import AlertChannel, AlertEvent, HealthFinding
from ..services.unified_import import UploadItem, import_objects
from ..services.email_templates import render_notification
from ..services.alerts import send_test_channel
from ..operational_forms import AlertChannelForm
from .test_independent_plugin import fixtures


class UserReportedRegressionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user=get_user_model().objects.create_superuser(username='regression23',password='test-only')
        now,ca_key,ca,key,certs=fixtures()
        csr=x509.CertificateSigningRequestBuilder().subject_name(certs[0].subject).sign(key,hashes.SHA256())
        contents=b'\n'.join([ca.public_bytes(serialization.Encoding.PEM),certs[0].public_bytes(serialization.Encoding.PEM),csr.public_bytes(serialization.Encoding.PEM),key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())])
        import_objects(uploads=[UploadItem('regression.pem',contents)],allowed_kinds={'certificate','private_key','csr'},user=cls.user,import_chain=True)

    def setUp(self):
        self.client.force_login(self.user)

    def url(self,name,**kwargs):
        return reverse('plugins:netbox_certificates:'+name,kwargs=kwargs or None)

    def test_real_health_scan_button_with_inventory_and_stale_findings(self):
        # Exercise the actual POST and scanner; mocking it would hide the local-import bug.
        response=self.client.post(self.url('health_refresh'))
        self.assertEqual(response.status_code,302)
        self.assertTrue(HealthFinding.objects.exists())
        response=self.client.post(self.url('health_refresh'))
        self.assertEqual(response.status_code,302)

    def test_public_material_on_main_page_private_material_stays_hidden(self):
        for model in (Certificate,CSR):
            obj=model.objects.first()
            response=self.client.get(obj.get_absolute_url())
            self.assertContains(response,obj.material.strip())
            self.assertContains(response,'NetBox ID')
            self.assertNotContains(response,'Advanced Extensions')
            old=self.client.get(self.url(model._meta.model_name+'_advanced',pk=obj.pk))
            self.assertRedirects(old, self.url(model._meta.model_name+'_extensions', pk=obj.pk))
        obj=PrivateKey.objects.first()
        response=self.client.get(obj.get_absolute_url())
        self.assertNotContains(response,'BEGIN PRIVATE KEY')
        self.assertNotContains(response,obj.encrypted_material)

    def test_webhook_form_ignores_hidden_smtp_fields_and_keeps_secret(self):
        from ..services.encryption import encrypt_text,decrypt_text
        channel=AlertChannel.objects.create(name='changed method',channel_type='email',enabled=False,smtp_password_encrypted=encrypt_text('preserve-me'))
        form=AlertChannelForm(data={'name':channel.name,'channel_type':'webhook','webhook_method':'POST','webhook_url':'https://example.test/notify','smtp_port':'invalid','smtp_password':'replace-me'},instance=channel)
        self.assertTrue(form.is_valid(),form.errors)
        saved=form.save()
        self.assertEqual(saved.smtp_port,587)
        self.assertEqual(decrypt_text(saved.smtp_password_encrypted),'preserve-me')
        self.assertEqual(decrypt_text(saved.webhook_url_encrypted),'https://example.test/notify')

    def test_smtp_test_failure_is_logged_with_code_and_safe_guidance(self):
        channel=AlertChannel.objects.create(name='SMTP diagnostic',channel_type='email',enabled=False)
        with patch('netbox_certificates.services.alerts._send_email',side_effect=smtplib.SMTPAuthenticationError(535,b'password=do-not-log')):
            with self.assertRaises(smtplib.SMTPAuthenticationError):send_test_channel(channel)
        event=AlertEvent.objects.get(channel=channel)
        self.assertEqual(event.status,'failed')
        self.assertIn('SMTP 535',event.error)
        self.assertIn('Authentication rejected',event.error)
        self.assertNotIn('do-not-log',event.error)
        response=self.client.get(self.url('logs'))
        self.assertContains(response,'SMTP 535')
        with patch('netbox_certificates.services.alerts._send_email',return_value=1):send_test_channel(channel)
        self.assertEqual(AlertEvent.objects.filter(channel=channel,status='delivered').count(),1)

    def test_email_layout_and_readable_dates(self):
        text,html=render_notification('Expiry',{'object':{'id':42,'display':'portal.example.test'},'finding':{'summary':'Certificate expires in 14 days.','severity':'warning','status':'active'},'notification_fields':[('Expires','2026-12-18T12:34:56+00:00')]})
        self.assertIn('Object ID',html)
        self.assertIn('42',html)
        self.assertNotIn('Review the following',html)
        self.assertNotIn('Generated by your',html)
        self.assertNotIn('2026-12-18T',html)
        self.assertRegex(html,r'2026-12-18 \d{2}:\d{2}:\d{2}')
        self.assertIn('#101c14',html)
        self.assertIn('#166534',html)

    def test_logs_tabs_and_overview_are_distinct(self):
        for tab in ('checks','events','findings'):
            response=self.client.get(self.url('logs'),{'tab':tab})
            self.assertEqual(response.status_code,200)
            self.assertContains(response,'aria-label="Log type"')
        response=self.client.get(self.url('dashboard'))
        for text in ('Action queue','Renewal planning','Endpoint check activity','nbcert-overview-grid'):
            self.assertContains(response,text)
        self.assertNotContains(response,'FindingTable_config')
