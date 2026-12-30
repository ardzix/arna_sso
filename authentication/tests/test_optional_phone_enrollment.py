from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import pyotp
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import AccessToken

from authentication.models import PhoneEnrollment, SSOAllowedRedirectURI, User
from authentication.remember_me import REMEMBER_COOKIE
from authentication.sso_views import _challenge_from_verifier


class OptionalPhoneEnrollmentTests(APITestCase):
    password = "synthetic-optional-phone-test"

    def setUp(self):
        cache.clear()
        self.client.default_format = "json"
        self.user = User.objects.create_user("optional-phone@example.test", self.password, is_active=True)

    def login(self, **selection):
        return self.client.post(reverse("login"), {
            "email": self.user.email, "password": self.password, **selection,
        })

    @patch("authentication.views.user_registered.send")
    def test_email_signup_accepts_no_phone_or_whatsapp_code(self, registered):
        response = self.client.post(reverse("register"), {
            "email": "new-optional-phone@example.test", "password": self.password,
        })
        self.assertEqual(response.status_code, 201)
        saved = User.objects.get(email="new-optional-phone@example.test")
        self.assertIsNone(saved.phone_number)
        self.assertFalse(saved.phone_verified)
        self.assertFalse(saved.is_active)
        registered.assert_called_once()
        self.assertFalse(PhoneEnrollment.objects.exists())

    def test_unverified_account_signs_in_without_phone_by_default(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("phone_enrollment_token", response.data)
        self.assertIs(AccessToken(response.data["access"])["phone_verified"], False)
        self.assertFalse(PhoneEnrollment.objects.exists())

    def test_password_opt_in_can_skip_expired_enrollment_and_still_finish_pkce(self):
        response = self.login(offer_phone_enrollment=True)
        self.assertEqual(response.status_code, 200)
        self.assertIs(AccessToken(response.data["access"])["phone_verified"], False)
        proof = response.data["phone_enrollment_token"]
        begin = self.client.post(reverse("sso_browser_session"), {"remember_me": True},
                                 HTTP_AUTHORIZATION="Bearer " + response.data["access"])
        self.assertEqual(begin.status_code, 200, begin.data)
        self.assertIn(REMEMBER_COOKIE, begin.cookies)

        PhoneEnrollment.objects.filter(user=self.user).update(expires_at=timezone.now())
        self.assertEqual(self.client.post(reverse("phone_enrollment_request"), {
            "phone_enrollment_token": proof, "phone_number": "081234567810",
        }).status_code, 401)
        verifier = "v" * 64
        redirect_uri = "https://account.arnatech.id/api/auth/callback"
        client_id = "arna-account"
        SSOAllowedRedirectURI.objects.get_or_create(client_id=client_id, redirect_uri=redirect_uri)
        continuation = self.client.get(reverse("sso_login_page"), {
            "client_id": client_id, "redirect_uri": redirect_uri, "state": "optional-phone",
            "code_challenge": _challenge_from_verifier(verifier, "S256"),
            "code_challenge_method": "S256",
        })
        self.assertEqual(continuation.status_code, 302)
        query = parse_qs(urlsplit(continuation["Location"]).query)
        self.assertEqual(query["state"], ["optional-phone"])
        app_session = self.client.post(reverse("sso_app_session"), {
            "grant_type": "authorization_code", "client_id": client_id, "redirect_uri": redirect_uri,
            "code": query["code"][0], "code_verifier": verifier,
        })
        self.assertEqual(app_session.status_code, 201)
        self.user.refresh_from_db()
        self.assertIsNone(self.user.phone_number)
        self.assertFalse(self.user.phone_verified)

    def test_mfa_completes_before_opt_in_enrollment_is_offered(self):
        self.user.mfa_enabled = True
        self.user.mfa_secret = pyotp.random_base32()
        self.user.save(update_fields=["mfa_enabled", "mfa_secret"])
        first = self.login(offer_phone_enrollment=True)
        self.assertIs(first.data["mfa_required"], True)
        self.assertNotIn("phone_enrollment_token", first.data)
        self.assertNotIn("access", first.data)
        second = self.client.post(reverse("mfa_verify"), {
            "token": first.data["token"], "mfa_token": pyotp.TOTP(self.user.mfa_secret).now(),
            "offer_phone_enrollment": True,
        })
        self.assertEqual(second.status_code, 200)
        self.assertIn("phone_enrollment_token", second.data)
        self.assertIn("access", second.data)

    @override_settings(SSO_GOOGLE_CLIENT_ID="synthetic-google-client")
    @patch("authentication.views.id_token.verify_oauth2_token")
    def test_google_sign_in_with_optional_enrollment_and_verified_account(self, verify):
        verify.return_value = {
            "sub": "synthetic-id", "email": "optional-google@gmail.com", "email_verified": True,
        }
        url = reverse("google-login")
        request = {"token": "synthetic-google", "offer_phone_enrollment": True}
        result = self.client.post(url, request)
        self.assertEqual(result.status_code, 200)
        self.assertIn("phone_enrollment_token", result.data)
        self.assertIs(AccessToken(result.data["access"])["phone_verified"], False)
        User.objects.filter(email=verify.return_value["email"]).update(
            phone_number="6281234567810", phone_verified=True,
        )
        result = self.client.post(url, request)
        self.assertEqual(result.status_code, 200)
        self.assertNotIn("phone_enrollment_token", result.data)
        self.assertIs(AccessToken(result.data["access"])["phone_verified"], True)
