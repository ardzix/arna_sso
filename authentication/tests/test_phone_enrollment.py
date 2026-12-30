from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest import skipUnless
from unittest.mock import patch

from django.core.cache import cache
from django.db import close_old_connections, connection
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone
from requests import Timeout
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import AccessToken

from authentication.libs.utils import send_otp_to_n8n
from authentication.models import PhoneEnrollment, PhoneEnrollmentDeliveryBucket, User
from authentication.phone_enrollment import MAX_GUESSES, MAX_SENDS, phone_enrollment_response
from authentication.phone_policy import phone_verification_required
from authentication.remember_me import revoke_all_browsers


@override_settings(SSO_REQUIRE_VERIFIED_PHONE=True, SSO_REVERSE_WHATSAPP_NUMBER="+6280000123456")
class PhoneEnrollmentTests(TestCase):
    request_url = "/api/auth/phone-enrollment/request/"
    verify_url = "/api/auth/phone-enrollment/verify/"
    sample_phone = "081234567899"
    normalized_phone = "6281234567899"

    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user(
            email="enrollment@example.test", password="synthetic-password", is_active=True,
        )
        self.token = self.issue(self.user)
        patcher = patch("authentication.phone_enrollment.send_otp_to_n8n")
        self.sender = patcher.start()
        self.addCleanup(patcher.stop)
        self.client = APIClient()

    def issue(self, user, *, interactive=True):
        response = phone_enrollment_response(user, interactive=interactive)
        self.assertTrue(response["phone_verification_required"])
        self.assertEqual(set(response), {"phone_verification_required", "phone_enrollment_token"})
        return response["phone_enrollment_token"]

    def request_code(self, phone=None, token=None):
        return self.client.post(
            self.request_url,
            {"phone_enrollment_token": self.token if token is None else token,
             "phone_number": self.sample_phone if phone is None else phone},
            format="json",
        )

    def verify(self, otp, token=None):
        return self.client.post(
            self.verify_url,
            {"phone_enrollment_token": self.token if token is None else token, "otp": otp},
            format="json",
        )

    def send_and_get_code(self, **kwargs):
        response = self.request_code(**kwargs)
        self.assertEqual(response.status_code, 200, response.json())
        self.assertEqual(response.json()["method"], "reverse")
        self.assertEqual(response.json()["whatsapp_url"], "https://wa.me/6280000123456?text=OTP")
        self.assertNotIn("otp", response.json())
        return self.sender.call_args.args[1]

    def test_verified_phone_is_required_and_number_format_is_bounded(self):
        self.assertTrue(phone_verification_required(self.user))
        self.user.phone_verified = True
        for value in (None, "", "6281234567890123456", "6281234ABC567890", "+62 (812) 3456-7899"):
            self.user.phone_number = value
            self.assertTrue(phone_verification_required(self.user))
        self.user.phone_number = self.normalized_phone
        self.assertFalse(phone_verification_required(self.user))
        with override_settings(SSO_REQUIRE_VERIFIED_PHONE=False):
            self.user.phone_number = None
            self.assertFalse(phone_verification_required(self.user))
        self.assertEqual(self.request_code(phone="6281234567890123456").status_code, 400)
        self.sender.assert_not_called()

    def test_success_links_number_and_mints_once_without_replacing_legacy_otp(self):
        self.user.otp = "123456"
        self.user.otp_expiration = timezone.now() + timedelta(minutes=1)
        self.user.save(update_fields=("otp", "otp_expiration"))
        otp = self.send_and_get_code(phone="+62 (812) 3456-7899")
        self.sender.assert_called_once_with(self.normalized_phone, otp, timeout=10)

        proof = PhoneEnrollment.objects.get(user=self.user)
        self.assertNotEqual(proof.token_hash, self.token)
        self.assertNotEqual(proof.otp_digest, otp)
        self.assertEqual(self.client.get("/api/auth/me/", HTTP_AUTHORIZATION="Bearer " + self.token).status_code, 401)
        verified = self.verify(otp)
        self.assertEqual(verified.status_code, 200)
        self.assertRegex(verified.headers["Cache-Control"], r"no-store")
        access = AccessToken(verified.json()["access"])
        self.assertEqual(access["phone_number"], self.normalized_phone)
        self.assertTrue(access["phone_verified"])
        self.assertIn("browser_auth_at", access)
        self.user.refresh_from_db()
        self.assertTrue(self.user.phone_verified)
        self.assertEqual(self.user.phone_number, self.normalized_phone)
        self.assertEqual(self.user.otp, "123456")
        self.assertEqual(self.verify(otp).json()["error"], "phone_enrollment_expired")
        self.assertEqual(self.request_code().status_code, 401)

    def test_noninteractive_proof_does_not_stamp_browser_auth(self):
        self.token = self.issue(self.user, interactive=False)
        response = self.verify(self.send_and_get_code())
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("browser_auth_at", AccessToken(response.json()["access"]))

    def test_account_locks_after_bounded_guesses_for_the_code(self):
        otp = self.send_and_get_code()
        wrong = "111111" if otp != "111111" else "222222"
        for _ in range(MAX_GUESSES):
            self.assertEqual(self.verify(wrong).status_code, 400)
        result = self.verify(otp)
        self.assertEqual(result.status_code, 429)
        self.assertEqual(result.json()["error"], "phone_otp_attempts_exhausted")
        self.user.refresh_from_db()
        self.assertFalse(self.user.phone_verified)

    def test_resend_limit_is_retained_when_user_signs_in_again(self):
        self.send_and_get_code()
        old_token = self.token
        self.token = self.issue(self.user)
        response = self.request_code()
        self.assertEqual(response.status_code, 429)
        self.assertGreater(response.json()["retry_after"], 0)
        self.assertEqual(response.headers["Retry-After"], str(response.json()["retry_after"]))
        self.assertEqual(self.request_code(token=old_token).status_code, 401)
        self.sender.assert_called_once()

    def test_destination_limit_is_shared_across_accounts(self):
        for index in range(MAX_SENDS):
            user = User.objects.create_user(email=f"account{index}@example.test", is_active=True)
            self.send_and_get_code(token=self.issue(user))
        response = self.request_code()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(self.sender.call_count, MAX_SENDS)
        self.assertEqual(PhoneEnrollmentDeliveryBucket.objects.count(), 1)

    def test_duplicate_number_claim_between_send_and_verify_is_rejected(self):
        otp = self.send_and_get_code()
        User.objects.create_user(
            email="other@example.test", is_active=True, phone_number=self.normalized_phone, phone_verified=True,
        )
        result = self.verify(otp)
        self.assertEqual(result.status_code, 409)
        self.assertEqual(result.json()["error"], "phone_unavailable")
        self.user.refresh_from_db()
        self.assertFalse(self.user.phone_verified)

    def test_expired_enrollment_and_revoked_security_generation_are_rejected(self):
        PhoneEnrollment.objects.filter(user=self.user).update(expires_at=timezone.now())
        self.assertEqual(self.request_code().json()["error"], "phone_enrollment_expired")
        self.token = self.issue(self.user)
        otp = self.send_and_get_code()
        revoke_all_browsers(self.user)
        self.assertEqual(self.verify(otp).json()["error"], "phone_enrollment_expired")

    def test_password_changed_after_send_requires_new_login(self):
        otp = self.send_and_get_code()
        self.user.set_password("changed-synthetic-password")
        self.user.save(update_fields=("password",))
        self.assertEqual(self.verify(otp).status_code, 401)

    def test_expired_whatsapp_code_cannot_complete_active_enrollment(self):
        otp = self.send_and_get_code()
        PhoneEnrollment.objects.filter(user=self.user).update(otp_expires_at=timezone.now())
        result = self.verify(otp)
        self.assertEqual(result.status_code, 400)
        self.assertEqual(result.json()["error"], "phone_otp_expired")

    def test_delivery_failure_is_retryable_without_exposing_provider_details(self):
        self.sender.side_effect = Timeout("synthetic-provider-detail")
        response = self.request_code()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["error"], "phone_delivery_unavailable")
        self.assertNotIn("synthetic-provider-detail", str(response.json()))
        self.assertNotIn("whatsapp_url", response.json())
        self.assertEqual(response.headers["Retry-After"], "60")
        self.assertEqual(self.request_code().status_code, 429)

    @override_settings(SSO_REVERSE_WHATSAPP_NUMBER="invalid?destination")
    def test_invalid_chat_configuration_does_not_publish_an_otp(self):
        result = self.request_code()
        self.assertEqual(result.status_code, 503)
        self.assertNotIn("whatsapp_url", result.json())
        self.assertFalse(PhoneEnrollment.objects.get(user=self.user).otp_digest)
        self.sender.assert_not_called()

    @override_settings(
        N8N_WEBHOOK_URL="https://n8n.example.test/webhook/",
        N8N_WEBHOOK_ID="test-route",
        N8N_WEBHOOK_AUTH_TOKEN="synthetic-auth",
    )
    @patch("authentication.libs.utils.requests.post")
    def test_reverse_webhook_keeps_existing_payload_and_does_not_follow_redirects(self, post):
        self.sender.side_effect = send_otp_to_n8n
        post.return_value.status_code = 202
        post.return_value.json.return_value = {"message": "ready"}
        otp = self.send_and_get_code()
        post.assert_called_once_with(
            "https://n8n.example.test/webhook/test-route",
            json={"phone_number": self.normalized_phone, "otp": otp},
            headers={"Content-Type": "application/json", "Authorization": "synthetic-auth"},
            timeout=10, allow_redirects=False,
        )
        self.assertEqual(self.verify(otp).status_code, 200)


@override_settings(SSO_REQUIRE_VERIFIED_PHONE=True)
@skipUnless(connection.vendor == "postgresql", "Requires shared PostgreSQL row locking.")
class PhoneEnrollmentConcurrencyTests(TransactionTestCase):
    def test_concurrent_correct_otp_requests_only_consume_the_proof_once(self):
        cache.clear()
        user = User.objects.create_user(email="parallel-enrollment@example.test", is_active=True)
        token = phone_enrollment_response(user)["phone_enrollment_token"]
        with patch("authentication.phone_enrollment.send_otp_to_n8n") as sender:
            response = APIClient().post(
                PhoneEnrollmentTests.request_url,
                {"phone_enrollment_token": token, "phone_number": PhoneEnrollmentTests.sample_phone},
                format="json",
            )
        self.assertEqual(response.status_code, 200)
        otp = sender.call_args.args[1]
        start = Barrier(2, timeout=10)

        def verify():
            close_old_connections()
            try:
                start.wait()
                return APIClient().post(
                    PhoneEnrollmentTests.verify_url,
                    {"phone_enrollment_token": token, "otp": otp},
                    format="json",
                ).status_code
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = [future.result(timeout=15) for future in (workers.submit(verify), workers.submit(verify))]
        self.assertCountEqual(results, (200, 401))
        user.refresh_from_db()
        self.assertTrue(user.phone_verified)
