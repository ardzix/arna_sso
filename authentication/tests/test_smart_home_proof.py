import base64
import hashlib
import io
import tempfile
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock, patch

import jwt
from django.conf import settings
from django.core.management import call_command
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase

from authentication.models import SSOAllowedRedirectURI, ServiceAccount, SmartHomeRefreshCredential, SmartHomeRefreshFamily, User
from authentication.smart_home_proof import MEMBERSHIP_AUDIENCE, MEMBERSHIP_SCOPE, SMART_HOME_CLIENT_ID
from authentication.smart_home_refresh import RETRY_GRACE, fingerprint, session_context
from organization.models import Organization, OrganizationMember


@override_settings(SSO_ALLOWED_REDIRECT_URIS=[], SMART_HOME_ARNASITE_TENANTS_URL="https://site.test/tenants/")
class SmartHomeProofTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user(email="smart-home@example.test", password="synthetic-password", is_active=True)
        self.org = Organization.objects.create(name="Synthetic Home", owner=self.user, package_type="Basic")
        self.tenant = str(uuid.uuid4())
        self.member = OrganizationMember.objects.create(user=self.user, organization=self.org, is_session_active=True)
        self.callback = "https://home.example.test/auth/callback"
        SSOAllowedRedirectURI.objects.create(client_id=SMART_HOME_CLIENT_ID, redirect_uri=self.callback)
        self.verifier = "s" * 43
        self.challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).decode().rstrip("=")
        self.service = ServiceAccount(name="Home Membership", client_id="home-membership-tests",
                                      scopes=[MEMBERSHIP_SCOPE], audiences=[MEMBERSHIP_AUDIENCE])
        self.service.set_client_secret("synthetic-membership-secret")
        self.service.save()

    def grant(self, **extra):
        self.client.force_authenticate(user=self.user)
        return self.client.post(reverse("sso_authorize_code"), {
            "client_id": SMART_HOME_CLIENT_ID, "redirect_uri": self.callback, "code_challenge": self.challenge,
            "code_challenge_method": "S256", "state": "test-state", **extra,
        }, format="json")

    def exchange(self, code):
        self.client.force_authenticate(user=None)
        return self.client.post(reverse("sso_token_exchange"), {
            "client_id": SMART_HOME_CLIENT_ID, "redirect_uri": self.callback, "code": code,
            "grant_type": "authorization_code", "code_verifier": self.verifier,
            "organization_id": str(uuid.uuid4()), "tenant_id": str(uuid.uuid4()), "role": "owner",
        }, format="json")

    def directory(self, tenant=None, organization=None):
        return {"results": [{"tenant_id": tenant or self.tenant,
                             "sso_organization_id": organization or str(self.org.pk), "is_active": True}]}

    def decode(self, token, audience=SMART_HOME_CLIENT_ID):
        return jwt.decode(token, settings.SIMPLE_JWT["VERIFYING_KEY"], algorithms=["RS256"], audience=audience,
                          issuer=settings.SIMPLE_JWT.get("ISSUER") or "https://sso.arnatech.id")

    def service_token(self):
        self.client.force_authenticate(user=None)
        response = self.client.post(reverse("service_token"), {
            "client_id": self.service.client_id, "client_secret": "synthetic-membership-secret", "audience": MEMBERSHIP_AUDIENCE,
        }, format="json")
        self.assertEqual(response.status_code, 200, response.data)
        return response.data["access"]

    def membership(self, **extra):
        return self.client.post(reverse("smart_home_membership"), {"subject": str(self.user.pk),
                                "organization_id": str(self.org.pk), "tenant_id": self.tenant, **extra}, format="json")

    def refresh_home(self, credentials, **updates):
        return self.client.post(reverse("smart_home_resource_refresh"), {
            "client_id": SMART_HOME_CLIENT_ID, "refresh": credentials["refresh"],
            "request_id": credentials["refresh_request_id"], **updates,
        }, format="json")

    @patch("authentication.smart_home_proof.requests.get")
    def test_pkce_issues_real_rs256_scoped_access_and_opaque_refresh_and_consumes_once(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        code = self.grant().data["code"]
        response = self.exchange(code)
        self.assertEqual(response.status_code, 200, response.data)
        self.assertEqual(response.data["refresh_expires_in"], 7 * 86400)
        self.assertEqual(len(response.data["refresh"]), 43)
        self.assertRegex(response.data["session_context"], r"^[A-Za-z0-9_-]{43}$")
        credential = SmartHomeRefreshCredential.objects.get()
        self.assertEqual(credential.credential_hash, fingerprint(response.data["refresh"]))
        self.assertEqual(credential.request_id_hash, fingerprint(response.data["refresh_request_id"]))
        self.assertNotEqual(credential.credential_hash, response.data["refresh"])
        claims = self.decode(response.data["access"])
        self.assertEqual((claims["sub"], claims["organization_id"], claims["tenant_id"]),
                         (str(self.user.pk), str(self.org.pk), self.tenant))
        self.assertEqual(claims["permissions"], ["smart_home.home.create"])
        self.assertEqual(claims["token_type"], "access")
        self.assertNotIn("user_id", claims)
        self.assertEqual(self.exchange(code).status_code, 400)
        self.assertEqual(SmartHomeRefreshFamily.objects.count(), 1)
        self.assertFalse(get.call_args.kwargs["allow_redirects"])

    @patch("authentication.smart_home_proof.requests.get")
    def test_refresh_rotation_idempotent_retry_and_different_request_revokes_family(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        first = self.exchange(self.grant().data["code"]).data
        self.assertEqual(self.refresh_home(first, client_id="other-app").status_code, 401)
        second = self.refresh_home(first)
        self.assertEqual(second.status_code, 200)
        self.assertIn("no-store", second["Cache-Control"])
        self.assertNotEqual(first["refresh"], second.data["refresh"])
        self.assertNotEqual(first["refresh_request_id"], second.data["refresh_request_id"])
        repeated = self.refresh_home(first)
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(repeated.data["refresh"], second.data["refresh"])
        self.assertEqual(repeated.data["refresh_request_id"], second.data["refresh_request_id"])
        self.assertEqual(get.call_count, 3)
        self.assertEqual(self.refresh_home(first, request_id="x" * 43).data, {"error": "invalid_refresh"})
        self.assertIsNotNone(SmartHomeRefreshFamily.objects.get().revoked_at)
        self.assertEqual(self.refresh_home(second.data).status_code, 401)

    @patch("authentication.smart_home_proof.requests.get")
    def test_stale_retry_does_not_revoke_and_logout_accepts_ancestor(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        first = self.exchange(self.grant().data["code"]).data
        second = self.refresh_home(first).data
        SmartHomeRefreshCredential.objects.filter(pk=fingerprint(first["refresh"])).update(
            consumed_at=timezone.now() - RETRY_GRACE - timedelta(seconds=1),
        )
        self.assertEqual(self.refresh_home(first).status_code, 409)
        self.assertIsNone(SmartHomeRefreshFamily.objects.get().revoked_at)
        self.assertEqual(self.refresh_home(second).status_code, 200)
        for refresh in (first["refresh"], first["refresh"], "y" * 43):
            response = self.client.post(reverse("smart_home_resource_revoke"), {
                "client_id": SMART_HOME_CLIENT_ID, "refresh": refresh,
            }, format="json")
            self.assertEqual((response.status_code, response.data), (200, {"revoked": True}))
        self.assertIsNotNone(SmartHomeRefreshFamily.objects.get().revoked_at)
        self.assertEqual(self.refresh_home(second).status_code, 401)

    @patch("authentication.smart_home_proof.requests.get")
    def test_refresh_outage_is_retryable_and_bound_selection_cannot_move(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        first = self.exchange(self.grant().data["code"]).data
        get.return_value = Mock(status_code=503)
        self.assertEqual(self.refresh_home(first).status_code, 503)
        self.assertIsNone(SmartHomeRefreshCredential.objects.get().consumed_at)
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        second = self.refresh_home(first).data
        self.assertEqual(self.decode(second["access"])["tenant_id"], self.tenant)
        different_tenant = uuid.uuid4()
        self.member.active_tenant_id = different_tenant
        self.member.save(update_fields=["active_tenant_id"])
        get.return_value.json.return_value = self.directory(str(different_tenant))
        self.assertEqual(self.refresh_home(second).status_code, 401)
        self.assertIsNotNone(SmartHomeRefreshFamily.objects.get().revoked_at)

    @patch("authentication.smart_home_proof.requests.get")
    def test_refresh_never_extends_absolute_expiry_or_mints_central_refresh(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        first = self.exchange(self.grant().data["code"]).data
        generic = self.client.post(reverse("token_refresh"), {"refresh": first["refresh"]}, format="json")
        self.assertIn(generic.status_code, (400, 401))
        family = SmartHomeRefreshFamily.objects.get()
        cutoff = timezone.now() + timedelta(seconds=46)
        SmartHomeRefreshFamily.objects.filter(pk=family.pk).update(expires_at=cutoff)
        second = self.refresh_home(first)
        self.assertEqual(second.status_code, 200)
        self.assertLessEqual(self.decode(second.data["access"])["exp"], int(cutoff.timestamp()))
        self.assertLessEqual(second.data["expires_in"], 46)
        self.assertEqual(SmartHomeRefreshFamily.objects.get().expires_at, cutoff)
        SmartHomeRefreshFamily.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.refresh_home(second.data).status_code, 401)

    @patch("authentication.smart_home_proof.requests.get")
    def test_session_context_is_stable_for_same_workspace_and_covers_all_scope_fields(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        first = self.exchange(self.grant().data["code"]).data
        rotated = self.refresh_home(first).data
        relogin = self.exchange(self.grant().data["code"]).data
        self.assertEqual(first["session_context"], rotated["session_context"])
        self.assertEqual(first["session_context"], relogin["session_context"])
        family = SmartHomeRefreshFamily.objects.first()
        for name in ("user_id", "organization_id", "tenant_id"):
            with patch.object(family, name, uuid.uuid4()):
                self.assertNotEqual(first["session_context"], session_context(family))
        other_tenant = uuid.uuid4()
        self.member.active_tenant_id = other_tenant
        self.member.save(update_fields=["active_tenant_id"])
        get.return_value.json.return_value = self.directory(str(other_tenant))
        moved_login = self.exchange(self.grant().data["code"]).data
        self.assertNotEqual(moved_login["session_context"], first["session_context"])

    @patch("authentication.smart_home_proof.requests.get")
    def test_resource_proof_cannot_authenticate_as_central_session(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        response = self.exchange(self.grant().data["code"])
        self.assertEqual(response.status_code, 200)
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + response.data["access"])
        response = self.client.post(reverse("sso_authorize_code"), {
            "client_id": SMART_HOME_CLIENT_ID, "redirect_uri": self.callback,
            "code_challenge": self.challenge, "code_challenge_method": "S256",
        }, format="json")
        self.assertIn(response.status_code, (401, 403))

    def test_plain_or_global_unregistered_callback_cannot_authorize(self):
        self.assertEqual(self.grant(code_challenge_method="plain").status_code, 400)
        SSOAllowedRedirectURI.objects.all().delete()
        with override_settings(SSO_ALLOWED_REDIRECT_URIS=[self.callback]):
            self.assertEqual(self.grant().status_code, 400)

    @patch("authentication.smart_home_proof.requests.get")
    def test_global_sso_audience_does_not_replace_resource_audiences(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        from rest_framework_simplejwt.state import token_backend
        with patch.object(token_backend, "audience", "central-sso"):
            response = self.exchange(self.grant().data["code"])
            self.assertEqual(response.status_code, 200)
            self.assertEqual(self.decode(response.data["access"])["aud"], SMART_HOME_CLIENT_ID)
            token = self.service_token()
            self.assertEqual(self.decode(token, MEMBERSHIP_AUDIENCE)["aud"], MEMBERSHIP_AUDIENCE)

    @patch("authentication.smart_home_proof.requests.get")
    def test_multiple_tenants_require_verified_active_selection(self, get):
        other = str(uuid.uuid4())
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {"results": self.directory()["results"] + self.directory(other)["results"]}
        self.assertEqual(self.exchange(self.grant().data["code"]).status_code, 403)
        self.member.active_tenant_id = uuid.UUID(other)
        self.member.save()
        response = self.exchange(self.grant().data["code"])
        self.assertEqual(self.decode(response.data["access"])["tenant_id"], other)

    @patch("authentication.smart_home_proof.requests.get")
    def test_viewer_does_not_receive_owner_creation_permission(self, get):
        actual_owner = User.objects.create_user(email="other-owner@example.test", is_active=True)
        self.org.owner = actual_owner
        self.org.save()
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        response = self.exchange(self.grant().data["code"])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.decode(response.data["access"])["permissions"], [])

    @patch("authentication.smart_home_proof.requests.get")
    def test_foreign_scope_or_directory_outage_fails_closed(self, get):
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory(organization=str(uuid.uuid4()))
        self.assertEqual(self.exchange(self.grant().data["code"]).status_code, 503)
        get.return_value = Mock(status_code=503)
        self.assertEqual(self.exchange(self.grant().data["code"]).status_code, 503)

    @patch("authentication.smart_home_proof.requests.get")
    def test_membership_checks_active_user_and_current_tenant_owner(self, get):
        token = self.service_token()
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + token)
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        self.assertTrue(self.membership().data["active"])
        self.user.is_active = False
        self.user.save()
        self.assertFalse(self.membership().data["active"])
        self.assertEqual(get.call_count, 1)

    @patch("authentication.smart_home_proof.requests.get")
    def test_current_owner_permission_is_removed_while_membership_remains(self, get):
        token = self.service_token()
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + token)
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = self.directory()
        self.assertEqual(self.membership().data["permissions"], ["smart_home.home.create"])
        owner = User.objects.create_user(email="replacement-owner@example.test", is_active=True)
        self.org.owner = owner
        self.org.save()
        answer = self.membership().data
        self.assertTrue(answer["active"])
        self.assertEqual(answer["permissions"], [])

    @patch("authentication.smart_home_proof.requests.get")
    def test_owner_change_during_directory_lookup_does_not_issue_old_permission(self, get):
        owner = User.objects.create_user(email="concurrent-owner@example.test", is_active=True)
        def lookup(*args, **kwargs):
            Organization.objects.filter(pk=self.org.pk).update(owner=owner)
            response = Mock(status_code=200)
            response.json.return_value = self.directory()
            return response
        get.side_effect = lookup
        result = self.exchange(self.grant().data["code"])
        self.assertEqual(result.status_code, 200)
        self.assertEqual(self.decode(result.data["access"])["permissions"], [])

    @patch("authentication.smart_home_proof.requests.get")
    def test_service_revocation_is_effective_even_before_token_expiry(self, get):
        token = self.service_token()
        self.service.is_active = False
        self.service.save()
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + token)
        self.assertEqual(self.membership().status_code, 401)
        get.assert_not_called()

    @patch("authentication.smart_home_proof.requests.get")
    def test_user_token_and_cross_scope_service_cannot_introspect(self, get):
        self.service.organization_id = uuid.uuid4()
        self.service.save()
        token = self.service_token()
        self.client.credentials(HTTP_AUTHORIZATION="Bearer " + token)
        self.assertEqual(self.membership().status_code, 403)
        get.assert_not_called()

    def test_mixed_privilege_service_not_issued_membership_token(self):
        self.service.scopes = [MEMBERSHIP_SCOPE, "storage.files.read"]
        self.service.save()
        self.client.force_authenticate(user=None)
        response = self.client.post(reverse("service_token"), {"client_id": self.service.client_id,
            "client_secret": "synthetic-membership-secret", "audience": MEMBERSHIP_AUDIENCE}, format="json")
        self.assertEqual(response.status_code, 400)

    def test_operator_registration_is_scoped_private_and_idempotent(self):
        folder = Path(tempfile.mkdtemp(prefix="smart-home-registration-"))
        output = folder / "membership.env"
        try:
            arguments = ["--callback", self.callback, "--client-id", "smart-home-generated",
                         "--organization", str(self.org.pk), "--tenant", self.tenant,
                         "--credential-output", str(output)]
            messages = io.StringIO()
            call_command("register_smart_home", *arguments, stdout=messages)
            values = dict(line.split("=", 1) for line in output.read_text().splitlines())
            account = ServiceAccount.objects.get(client_id="smart-home-generated")
            self.assertEqual(account.scopes, [MEMBERSHIP_SCOPE])
            self.assertEqual(account.audiences, [MEMBERSHIP_AUDIENCE])
            self.assertEqual(str(account.organization_id), str(self.org.pk))
            self.assertTrue(account.check_client_secret(values["ARNA_IAM_CLIENT_SECRET"]))
            self.assertNotIn(values["ARNA_IAM_CLIENT_SECRET"], messages.getvalue())
            before = output.read_bytes()
            call_command("register_smart_home", *arguments, stdout=messages)
            self.assertTrue(output.read_bytes() == before)
            self.assertEqual(ServiceAccount.objects.filter(client_id="smart-home-generated").count(), 1)
        finally:
            output.unlink(missing_ok=True)
            folder.rmdir()

    def test_operator_registration_never_overwrites_or_leaves_partial_account(self):
        folder = Path(tempfile.mkdtemp(prefix="smart-home-registration-"))
        output = folder / "membership.env"
        output.write_text("existing private credential", encoding="utf-8")
        try:
            with self.assertRaises(FileExistsError):
                call_command("register_smart_home", "--callback", "https://new-home.example.test/auth/callback",
                    "--client-id", "smart-home-new", "--organization", str(self.org.pk),
                    "--credential-output", str(output), stdout=io.StringIO())
            self.assertFalse(ServiceAccount.objects.filter(client_id="smart-home-new").exists())
            self.assertFalse(SSOAllowedRedirectURI.objects.filter(redirect_uri="https://new-home.example.test/auth/callback").exists())
            self.assertEqual(output.read_text(), "existing private credential")
        finally:
            output.unlink(missing_ok=True)
            folder.rmdir()
