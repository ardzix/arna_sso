from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest import skipUnless
from unittest.mock import patch

from django.core.cache import cache
from django.db import close_old_connections, connection
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils.timezone import now
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import AccessToken

from authentication.libs.utils import send_otp_to_n8n, send_otp_whatsapp
from authentication.models import ServiceAccount, TrustedRegistration, User
from authentication.otp_purpose import EMAIL_ACTIVATION, PASSWORD_RESET, WA_LINK, WA_LOGIN, WA_REGISTER, set_otp


@override_settings(SSO_REQUIRE_VERIFIED_PHONE=True)
class WhatsAppOtpPurposeTests(TestCase):
    phone = "6281212345678"
    code = "613425"

    def setUp(self):
        self.client = APIClient()
        cache.clear()

    def auth_post(self, action, data):
        return self.client.post(f"/api/auth/{action}/", data, format="json")

    def wa_post(self, action, **data):
        return self.auth_post(f"wa/{action}", data)

    def create_user(self, *, active=True, verified=False, email="owner@example.test", password=None):
        return User.objects.create_user(
            email=email, password=password, phone_number=self.phone,
            phone_verified=verified, is_active=active,
        )

    def test_explicit_signup_otp_only_works_for_signup_and_enables_account(self):
        for start, sender, phone in (
            ("register-request", send_otp_whatsapp, self.phone),
            ("reverse/register-request", send_otp_to_n8n, "6281212345679"),
        ):
            with self.subTest(start=start):
                with patch("authentication.wa_views.generate_otp", return_value=self.code), patch(
                    "authentication.wa_views.async_task",
                ) as delivery:
                    with self.captureOnCommitCallbacks(execute=True):
                        response = self.wa_post(start, phone=phone, email="unverified@example.test")
                    self.assertEqual(response.status_code, 200)
                    delivery.assert_called_once_with(sender, phone, self.code)
                user = User.objects.get(phone_number=phone)
                self.assertFalse(user.is_active)
                self.assertEqual(user.email, f"wa_{phone}@arnatech.local")
                self.assertEqual(user.otp_purpose, WA_REGISTER)
                self.assertEqual(self.wa_post("verify-otp", phone=phone, otp=self.code).status_code, 400)
                verified = self.wa_post("register-verify", phone=phone, otp=self.code)
                self.assertEqual(verified.status_code, 200)
                self.assertTrue(AccessToken(verified.data["access"])["phone_verified"])
                self.assertEqual(self.wa_post("register-verify", phone=phone, otp=self.code).status_code, 400)

    def test_reverse_login_does_not_forward_or_consume_an_email_code(self):
        user = self.create_user()
        for purpose in (EMAIL_ACTIVATION, PASSWORD_RESET):
            with self.subTest(purpose=purpose):
                set_otp(user, self.code, purpose=purpose, recipient=user.email)
                user.save()
                with patch("authentication.wa_views.send_otp_to_n8n") as send:
                    self.assertEqual(self.wa_post("reverse/send-otp", phone=self.phone).status_code, 429)
                send.assert_not_called()
                self.assertEqual(self.wa_post("verify-otp", phone=self.phone, otp=self.code).status_code, 400)
                user.refresh_from_db()
                self.assertFalse(user.phone_verified)
                self.assertEqual(user.otp_purpose, purpose)

    def test_reverse_login_allows_a_trusted_phone_pending_activation(self):
        user = self.create_user(active=False)
        service = ServiceAccount.objects.create(name="Synthetic registrations", client_id="synthetic")
        TrustedRegistration.objects.create(
            service=service, user=user, user_created=True, proof_hash="a" * 64, payload_hash="b" * 64,
        )
        with patch("authentication.wa_views.generate_otp", return_value=self.code), patch(
            "authentication.wa_views.send_otp_to_n8n",
        ) as send:
            self.assertEqual(self.wa_post("reverse/send-otp", phone=self.phone).status_code, 200)
            self.assertEqual(self.wa_post("reverse/send-otp", phone=self.phone).status_code, 200)
        self.assertEqual([call.args for call in send.call_args_list], [(self.phone, self.code)] * 2)
        self.assertEqual(self.wa_post("register-verify", phone=self.phone, otp=self.code).status_code, 400)
        verified = self.wa_post("verify-otp", phone=self.phone, otp=self.code)
        self.assertEqual(verified.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertTrue(user.phone_verified)
        self.assertIsNone(user.otp)

    def test_reverse_login_keeps_a_disabled_verified_account_disabled(self):
        user = self.create_user(active=False, verified=True)
        set_otp(user, self.code, purpose=WA_LOGIN, recipient=self.phone)
        user.save()
        with patch("authentication.wa_views.send_otp_to_n8n") as send:
            self.assertEqual(self.wa_post("reverse/send-otp", phone=self.phone).status_code, 400)
        send.assert_not_called()
        self.assertEqual(self.wa_post("verify-otp", phone=self.phone, otp=self.code).status_code, 400)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_pending_legacy_signup_keeps_only_phone_identity_after_verification(self):
        address = "legacy@example.test"
        with self.settings(SSO_REQUIRE_VERIFIED_PHONE=False), patch(
            "authentication.wa_views.generate_otp", return_value=self.code,
        ):
            response = self.wa_post("register-request", phone=self.phone, email=address)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.get(phone_number=self.phone).email, address)
        with patch("authentication.wa_views.send_otp_to_n8n") as send:
            self.assertEqual(self.wa_post("reverse/send-otp", phone=self.phone).status_code, 400)
        send.assert_not_called()
        verified = self.wa_post("register-verify", phone=self.phone, otp=self.code)
        self.assertEqual(verified.status_code, 200)
        self.assertFalse(User.objects.filter(email=address).exists())
        self.assertEqual(User.objects.get(phone_number=self.phone).email, f"wa_{self.phone}@arnatech.local")

    def test_old_reverse_login_cannot_activate_pending_unverified_email(self):
        with self.settings(SSO_REQUIRE_VERIFIED_PHONE=False), patch(
            "authentication.wa_views.generate_otp", return_value=self.code,
        ), patch("authentication.wa_views.send_otp_to_n8n"):
            response = self.wa_post("reverse/send-otp", phone=self.phone, email="legacy@example.test")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.wa_post("verify-otp", phone=self.phone, otp=self.code).status_code, 400)
        self.assertFalse(User.objects.get(phone_number=self.phone).is_active)

    def test_whatsapp_login_still_requires_mfa(self):
        user = self.create_user(verified=True)
        user.mfa_secret = "JBSWY3DPEHPK3PXP"
        set_otp(user, self.code, purpose=WA_LOGIN, recipient=self.phone)
        user.save()
        response = self.wa_post("verify-otp", phone=self.phone, otp=self.code)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data["mfa_required"])
        self.assertNotIn("access", response.data)
        self.assertNotIn("refresh", response.data)

    def test_phone_link_requires_the_phone_that_received_the_otp(self):
        user = self.create_user(verified=True)
        self.client.force_authenticate(user)
        set_otp(user, self.code, purpose=WA_LINK, recipient="6281212345680")
        user.pending_phone = "6281212345681"
        user.save()
        self.assertEqual(self.wa_post("verify-link", otp=self.code).status_code, 400)
        user.refresh_from_db()
        self.assertEqual(user.phone_number, self.phone)
        user.pending_phone = "6281212345680"
        user.save(update_fields=["pending_phone"])
        self.assertEqual(self.wa_post("verify-link", otp=self.code).status_code, 200)
        user.refresh_from_db()
        self.assertEqual(user.phone_number, "6281212345680")
        self.assertIsNone(user.pending_phone)

    def test_pending_otp_stops_after_five_invalid_submissions(self):
        user = self.create_user(verified=True)
        set_otp(user, self.code, purpose=WA_LOGIN, recipient=self.phone)
        user.save()
        for _ in range(5):
            self.assertEqual(self.wa_post("verify-otp", phone=self.phone, otp="999999").status_code, 400)
        user.refresh_from_db()
        self.assertEqual(user.otp_failed_attempts, 5)
        self.assertEqual(self.wa_post("verify-otp", phone=self.phone, otp=self.code).status_code, 400)

    def test_legacy_unbound_otp_requires_policy_to_be_off(self):
        user = self.create_user()
        user.otp = self.code
        user.otp_expiration = now() + timedelta(minutes=5)
        user.save(update_fields=["otp", "otp_expiration"])
        self.assertEqual(self.wa_post("verify-otp", phone=self.phone, otp=self.code).status_code, 400)
        with self.settings(SSO_REQUIRE_VERIFIED_PHONE=False):
            self.assertEqual(self.wa_post("verify-otp", phone=self.phone, otp=self.code).status_code, 200)


@skipUnless(connection.vendor == "postgresql", "Requires PostgreSQL row locks.")
@override_settings(SSO_REQUIRE_VERIFIED_PHONE=True)
class WhatsAppOtpConsumptionTests(TransactionTestCase):
    def test_two_pending_submissions_only_consume_one_challenge(self):
        phone, code = "6281212345682", "613425"
        user = User.objects.create_user(
            email="parallel@example.test", password=None, phone_number=phone,
            phone_verified=True, is_active=True,
        )
        set_otp(user, code, purpose=WA_LOGIN, recipient=phone)
        user.save()
        start = Barrier(2)

        def verify(_):
            close_old_connections()
            try:
                start.wait(timeout=5)
                return APIClient().post(
                    "/api/auth/wa/verify-otp/", {"phone": phone, "otp": code}, format="json",
                ).status_code
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(verify, range(2)))
        self.assertEqual(sorted(results), [200, 400])
        user.refresh_from_db()
        self.assertIsNone(user.otp)
