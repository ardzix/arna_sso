from datetime import timedelta
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import pyotp
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import AccessToken, UntypedToken

from authentication.browser_auth import stamp_browser_auth
from authentication.models import PhoneEnrollment, ServiceAccount, SSOAllowedRedirectURI, User
from authentication.remember_me import BROWSER_COOKIE, REMEMBER_COOKIE
from authentication.serializers import MyTokenObtainPairSerializer
from authentication.sso_views import _challenge_from_verifier


@override_settings(SSO_REQUIRE_VERIFIED_PHONE=True)
class RequiredPhonePolicyTests(APITestCase):
    password = "synthetic-enrollment-test"

    def setUp(self):
        cache.clear()
        self.client.default_format = "json"
        self.user = User.objects.create_user("sso-phone@example.test", self.password, is_active=True)
        self.verifier = "v" * 64
        self.params = {
            "client_id": "arna-account",
            "redirect_uri": "https://account.arnatech.id/api/auth/callback",
            "state": "synthetic-state",
            "code_challenge": _challenge_from_verifier(self.verifier, "S256"),
            "code_challenge_method": "S256",
        }
        SSOAllowedRedirectURI.objects.get_or_create(
            client_id=self.params["client_id"], redirect_uri=self.params["redirect_uri"],
        )

    def password_login(self):
        return self.client.post(reverse("login"), {"email": self.user.email, "password": self.password})

    def assert_enrollment_only(self, response):
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.data["phone_verification_required"], True)
        self.assertTrue(response.data["phone_enrollment_token"])
        self.assertNotIn("access", response.data)
        self.assertNotIn("refresh", response.data)
        return response.data["phone_enrollment_token"]

    @patch("authentication.views.user_registered.send")
    def test_email_registration_requires_activation_before_issuing_any_credentials(self, registered):
        email = "new-sso-phone@example.test"
        signup = self.client.post(reverse("register"), {"email": email, "password": self.password})
        self.assertEqual(signup.status_code, 201)
        self.assertIs(signup.data["email_verification_required"], True)
        self.assertIs(signup.data["phone_verification_required"], True)
        self.assertNotIn("access", signup.data)
        self.assertNotIn("refresh", signup.data)
        self.assertNotIn("phone_enrollment_token", signup.data)
        registered.assert_called_once()
        self.assertFalse(User.objects.get(email=email).is_active)

    @patch("authentication.phone_enrollment.send_otp_to_n8n")
    def test_password_enrollment_opens_remembered_pkce_session_only_after_otp(self, send_otp):
        enrollment = self.assert_enrollment_only(self.password_login())
        denied = self.client.get(reverse("manage_user"), HTTP_AUTHORIZATION=f"Bearer {enrollment}")
        self.assertEqual(denied.status_code, 401)
        requested = self.client.post("/api/auth/phone-enrollment/request/", {
            "phone_enrollment_token": enrollment, "phone_number": "081234567810",
        })
        self.assertEqual(requested.status_code, 200)
        self.assertEqual(requested.data["method"], "reverse")
        sent_phone, otp = send_otp.call_args.args[:2]
        self.assertEqual(sent_phone, "6281234567810")
        verified = self.client.post("/api/auth/phone-enrollment/verify/", {
            "phone_enrollment_token": enrollment, "otp": otp,
        })
        self.assertEqual(verified.status_code, 200)
        claims = AccessToken(verified.data["access"])
        self.assertIs(claims["phone_verified"], True)
        self.assertTrue(claims["browser_auth_at"])
        browser = self.client.post(reverse("sso_browser_session"), {
            **self.params, "remember_me": True,
        }, HTTP_AUTHORIZATION="Bearer " + verified.data["access"])
        self.assertEqual(browser.status_code, 200)
        self.assertIn(REMEMBER_COOKIE, browser.cookies)
        query = parse_qs(urlsplit(browser.data["redirect_url"]).query)
        self.assertEqual(query["state"], [self.params["state"]])
        app = self.client.post(reverse("sso_app_session"), {
            "grant_type": "authorization_code", "client_id": self.params["client_id"],
            "redirect_uri": self.params["redirect_uri"], "code": query["code"][0],
            "code_verifier": self.verifier,
        })
        self.assertEqual(app.status_code, 201)

    def test_factor_precedes_phone_enrollment_and_failed_factor_issues_no_enrollment(self):
        self.user.mfa_secret = pyotp.random_base32()
        self.user.mfa_enabled = True
        self.user.save(update_fields=["mfa_secret", "mfa_enabled"])
        first = self.password_login()
        self.assertEqual(first.status_code, 200)
        self.assertIs(first.data["mfa_required"], True)
        self.assertNotIn("phone_enrollment_token", first.data)
        self.assertFalse(PhoneEnrollment.objects.exists())
        rejected = self.client.post(reverse("mfa_verify"), {
            "token": first.data["token"], "mfa_token": "invalid",
        })
        self.assertEqual(rejected.status_code, 400)
        self.assertNotIn("phone_enrollment_token", rejected.data)
        result = self.client.post(reverse("mfa_verify"), {
            "token": first.data["token"], "mfa_token": pyotp.TOTP(self.user.mfa_secret).now(),
        })
        self.assert_enrollment_only(result)

    @override_settings(SSO_GOOGLE_CLIENT_ID="synthetic-google-client")
    @patch("authentication.views.id_token.verify_oauth2_token")
    def test_new_google_account_needs_phone_and_existing_verified_account_gets_access(self, verify):
        email = "synthetic-phone-google@gmail.com"
        verify.return_value = {"sub": "synthetic-sub", "email": email, "email_verified": True}
        self.assert_enrollment_only(self.client.post(reverse("google-login"), {"token": "synthetic-token"}))
        User.objects.filter(email=email).update(phone_number="6281234567811", phone_verified=True)
        verified = self.client.post(reverse("google-login"), {"token": "synthetic-token"})
        self.assertEqual(verified.status_code, 200)
        self.assertIs(AccessToken(verified.data["access"])["phone_verified"], True)
        self.assertNotIn("phone_enrollment_token", verified.data)

    def test_service_account_token_is_outside_the_human_phone_policy(self):
        service = ServiceAccount(name="Synthetic service", client_id="phone-policy-test-service",
                                 audiences=["arna-commerce"], scopes=["commerce.entitlements.read:arna-crm"])
        service.set_client_secret("synthetic-enrollment-test-service-secret")
        service.save()
        result = self.client.post(reverse("service_token"), {
            "client_id": service.client_id, "client_secret": "synthetic-enrollment-test-service-secret",
            "audience": "arna-commerce",
        })
        self.assertEqual(result.status_code, 200)
        self.assertEqual(UntypedToken(result.data["access"])["aud"], "arna-commerce")

    def test_legacy_access_refresh_authorization_code_and_remember_do_not_skip_requirement(self):
        with override_settings(SSO_REQUIRE_VERIFIED_PHONE=False):
            refresh = MyTokenObtainPairSerializer.get_token(self.user)
            access = stamp_browser_auth(refresh.access_token, self.user)
            auth = {"HTTP_AUTHORIZATION": "Bearer " + access}
            created = self.client.post(reverse("sso_browser_session"), {
                **self.params, "remember_me": True,
            }, **auth)
            self.assertEqual(created.status_code, 200)
            code = parse_qs(urlsplit(created.data["redirect_url"]).query)["code"][0]
            previous_app = self.client.post(reverse("sso_app_session"), {
                "grant_type": "authorization_code", "client_id": self.params["client_id"],
                "redirect_uri": self.params["redirect_uri"], "code": code, "code_verifier": self.verifier,
            })
            self.assertEqual(previous_app.status_code, 201)
            next_login = self.client.get(reverse("sso_login_page"), self.params)
            self.assertEqual(next_login.status_code, 302)
            code = parse_qs(urlsplit(next_login["Location"]).query)["code"][0]

        self.assertEqual(self.client.get(reverse("manage_user"), **auth).status_code, 403)
        self.assertEqual(self.client.post(reverse("token_refresh"), {"refresh": str(refresh)}).status_code, 403)
        self.assertEqual(self.client.post(reverse("sso_authorize_code"), self.params, **auth).status_code, 403)
        self.assertEqual(self.client.post(reverse("sso_browser_session"), {"remember_me": True}, **auth).status_code, 403)
        exchange = {
            "grant_type": "authorization_code", "client_id": self.params["client_id"],
            "redirect_uri": self.params["redirect_uri"], "code": code, "code_verifier": self.verifier,
        }
        self.assertEqual(self.client.post(reverse("sso_token_exchange"), exchange).status_code, 403)
        self.assertEqual(self.client.post(reverse("sso_app_session"), exchange).status_code, 401)
        self.assertEqual(self.client.post(reverse("sso_app_session_resolve"), {
            "client_id": self.params["client_id"],
        }, HTTP_AUTHORIZATION="Bearer " + previous_app.data["session"]).status_code, 401)
        self.assertContains(self.client.get(reverse("sso_login_page"), self.params), 'id="passwordForm"')
        Session.objects.filter(pk=created.cookies[BROWSER_COOKIE].value).update(
            expire_date=timezone.now() - timedelta(seconds=1),
        )
        after = self.client.get(reverse("sso_login_page"), self.params)
        self.assertContains(after, 'id="passwordForm"')
        self.assertNotIn(BROWSER_COOKIE, after.cookies)
