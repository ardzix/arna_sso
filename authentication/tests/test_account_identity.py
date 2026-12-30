import re
from datetime import timedelta
from unittest.mock import patch

from django.core import mail
from django.test import Client, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from authentication.models import AccountIdentityChange, User
from authentication.remember_me import create_browser_session, get_browser_generation
from authentication.serializers import MyTokenObtainPairSerializer
from authentication.sso_views import SSO_BROWSER_COOKIE


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend", SSO_REVERSE_WHATSAPP_NUMBER="628111111111")
class AccountIdentityTests(TestCase):
    url = "/account/security/"

    def setUp(self):
        self.user = User.objects.create_user("before@example.com", "A-long-test-password",
                                            is_active=True, phone_number="6285111111111", phone_verified=True)

    def browser(self, *, recent=True, enforce_csrf_checks=False):
        client = Client(enforce_csrf_checks=enforce_csrf_checks)
        store = create_browser_session(self.user)
        if recent:
            store["identity_management_at"] = int(timezone.now().timestamp())
            store.save()
        client.cookies[SSO_BROWSER_COOKIE] = store.session_key
        return client

    def test_read_api_and_legacy_credential_write_guard(self):
        client = APIClient()
        self.assertEqual(client.get("/api/auth/identity/").status_code, 401)
        token = MyTokenObtainPairSerializer.access_for_user(self.user)
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
        self.assertEqual(client.get("/api/auth/identity/").json(), {
            "email": "before@example.com", "phone_number": "6285111111111", "phone_verified": True,
        })
        self.assertEqual(client.patch("/api/auth/identity/", {"email": "new@example.com"}, format="json").status_code, 405)
        self.assertEqual(client.patch("/api/auth/me/", {"email": "new@example.com"}, format="json").status_code, 400)
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "before@example.com")

    def test_recent_authentication_and_csrf_required(self):
        self.assertRedirects(self.browser(recent=False).get(self.url), "/login/?manage=identity",
                             fetch_redirect_response=False)
        client = self.browser(enforce_csrf_checks=True)
        self.assertEqual(client.get(self.url).status_code, 200)
        self.assertEqual(client.post(self.url, {"action": "request", "kind": "email",
                                              "destination": "new@example.com"}).status_code, 403)
        self.assertFalse(AccountIdentityChange.objects.exists())

    def test_email_change_verifies_new_address_and_retires_browser_sessions(self):
        client = self.browser()
        self.assertEqual(client.post(self.url, {"action": "request", "kind": "email",
                                               "destination": "New@Example.com"}).status_code, 200)
        self.assertEqual(mail.outbox[0].to, ["new@example.com"])
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "before@example.com")
        code = re.search(r"\b[0-9]{6}\b", mail.outbox[0].body).group()
        self.assertNotEqual(AccountIdentityChange.objects.get(user=self.user).otp_digest, code)
        self.assertEqual(self.browser().post(self.url, {"action": "confirm", "otp": code}).status_code, 400)
        with self.captureOnCommitCallbacks(execute=True):
            response = client.post(self.url, {"action": "confirm", "otp": code})
        self.assertContains(response, "Perubahan tersimpan")
        self.assertEqual(mail.outbox[1].to, ["before@example.com"])
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "new@example.com")
        self.assertEqual(get_browser_generation(self.user.pk), 1)
        self.assertRedirects(client.post(self.url, {"action": "confirm", "otp": code}), "/login/?manage=identity",
                             fetch_redirect_response=False)

    @patch("authentication.account_identity.send_otp_to_n8n")
    def test_number_replacement_preserves_old_number_until_verified(self, send_otp):
        User.objects.filter(pk=self.user.pk).update(otp="128965", otp_expiration=timezone.now() + timedelta(minutes=1))
        client = self.browser()
        payload = {"action": "request", "kind": "phone", "destination": "0852 1111 1111"}
        self.assertContains(client.post(self.url, payload), "https://wa.me/628111111111?text=OTP")
        self.assertContains(client.get(self.url), "Kode verifikasi")
        self.assertEqual(client.post(self.url, payload).status_code, 429)
        destination, code = send_otp.call_args.args
        self.assertEqual(destination, "6285211111111")
        wrong = "123456" if code != "123456" else "654321"
        self.assertEqual(client.post(self.url, {"action": "confirm", "otp": wrong}).status_code, 400)
        self.user.refresh_from_db()
        self.assertEqual(self.user.phone_number, "6285111111111")
        self.assertEqual(client.post(self.url, {"action": "confirm", "otp": code}).status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.phone_number, destination)
        self.assertTrue(self.user.phone_verified)
        self.assertIsNone(self.user.otp)

    def test_expired_challenge_and_duplicate_address_cannot_change_identity(self):
        client = self.browser()
        User.objects.create_user("used@example.com", "another-long-password", is_active=True)
        self.assertEqual(client.post(self.url, {"action": "request", "kind": "email",
                                               "destination": "USED@example.com"}).status_code, 409)
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(client.post(self.url, {"action": "request", "kind": "email",
                                               "destination": "free@example.com"}).status_code, 200)
        AccountIdentityChange.objects.filter(user=self.user).update(expires_at=timezone.now() - timedelta(seconds=1))
        code = re.search(r"\b[0-9]{6}\b", mail.outbox[0].body).group()
        self.assertEqual(client.post(self.url, {"action": "confirm", "otp": code}).status_code, 400)
