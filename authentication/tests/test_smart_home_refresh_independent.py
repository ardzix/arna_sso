import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest import skipUnless
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import jwt
from django.conf import settings
from django.db import close_old_connections, connection
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient, APITransactionTestCase
from rest_framework_simplejwt.tokens import AccessToken

from authentication.models import SSOAllowedRedirectURI, SmartHomeRefreshCredential, SmartHomeRefreshFamily, User
from authentication.browser_auth import stamp_browser_auth
from authentication.smart_home_proof import SMART_HOME_CLIENT_ID
from organization.models import Organization, OrganizationMember


@override_settings(SSO_ALLOWED_REDIRECT_URIS=[], SMART_HOME_ARNASITE_TENANTS_URL="https://directory.example.test/tenants/")
class SmartHomeRefreshIndependentTests(APITransactionTestCase):
    def setUp(self):
        self.user = User.objects.create_user(email="independent-refresh@example.test", is_active=True)
        self.organization = Organization.objects.create(name="Independent QA", owner=self.user, package_type="Basic")
        self.tenant = uuid4()
        self.member = OrganizationMember.objects.create(
            user=self.user, organization=self.organization, active_tenant_id=self.tenant, is_session_active=True
        )
        self.callback = "https://home.example.test/auth/callback"
        SSOAllowedRedirectURI.objects.create(client_id=SMART_HOME_CLIENT_ID, redirect_uri=self.callback)
        mock = patch("authentication.smart_home_proof.requests.get")
        self.directory = mock.start()
        self.addCleanup(mock.stop)
        self.publish_tenants(self.tenant)

    def publish_tenants(self, *tenants):
        response = Mock(status_code=200)
        response.json.return_value = {"results": [
            {"tenant_id": str(tenant), "sso_organization_id": str(self.organization.pk), "is_active": True}
            for tenant in tenants
        ]}
        self.directory.return_value = response

    def issue(self, central_browser=None):
        verifier = "i" * 43
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = {
            "client_id": SMART_HOME_CLIENT_ID, "redirect_uri": self.callback,
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "independent-state",
        }
        if central_browser is None:
            browser = APIClient()
            browser.force_authenticate(user=self.user)
            grant = browser.post(reverse("sso_authorize_code"), params, format="json")
            self.assertEqual(grant.status_code, 201, grant.data)
            code = grant.data["code"]
        else:
            central_browser.get("/login/", params)
            grant = central_browser.post(reverse("sso_browser_session"), params, content_type="application/json",
                                         HTTP_AUTHORIZATION="Bearer " + stamp_browser_auth(AccessToken.for_user(self.user), self.user),
                                         HTTP_X_CSRFTOKEN=central_browser.cookies["csrftoken"].value,
                                         HTTP_ORIGIN="https://sso.arnatech.id")
            self.assertEqual(grant.status_code, 200, grant.content)
            callback = urlsplit(grant.json()["redirect_url"])
            code = parse_qs(callback.query)["code"][0]
        exchange = self.client.post(reverse("sso_token_exchange"), {
            "client_id": SMART_HOME_CLIENT_ID, "redirect_uri": self.callback, "code": code,
            "grant_type": "authorization_code", "code_verifier": verifier,
        }, format="json")
        self.assertEqual(exchange.status_code, 200, exchange.data)
        return exchange.data

    @staticmethod
    def refresh(pair, client=None, **fields):
        client = client or APIClient()
        return client.post(reverse("smart_home_resource_refresh"), {
            "client_id": SMART_HOME_CLIENT_ID, "refresh": pair["refresh"],
            "request_id": pair["refresh_request_id"], **fields,
        }, format="json")

    def decode(self, access):
        return jwt.decode(access, settings.SIMPLE_JWT["VERIFYING_KEY"], algorithms=["RS256"],
                          audience=SMART_HOME_CLIENT_ID,
                          issuer=settings.SIMPLE_JWT.get("ISSUER") or "https://sso.arnatech.id")

    def test_exchange_creates_one_scoped_family_of_hashed_credentials(self):
        pair = self.issue()
        family = SmartHomeRefreshFamily.objects.get()
        credential = SmartHomeRefreshCredential.objects.get(family=family)
        self.assertEqual((family.user_id, family.organization_id, family.member_id, family.tenant_id),
                         (self.user.pk, self.organization.pk, self.member.pk, self.tenant))
        self.assertEqual(len(credential.credential_hash), 64)
        self.assertEqual(len(credential.request_id_hash), 64)
        self.assertNotIn(pair["refresh"], (credential.credential_hash, credential.request_id_hash))
        self.assertNotIn(pair["refresh_request_id"], (credential.credential_hash, credential.request_id_hash))
        claims = self.decode(pair["access"])
        self.assertEqual(claims["exp"] - claims["iat"], 300)
        self.assertEqual(claims["permissions"], ["smart_home.home.create"])
        self.assertLessEqual(pair["refresh_expires_in"], int(timedelta(days=7).total_seconds()))
        generic = self.client.post(reverse("token_refresh"), {"refresh": pair["refresh"]}, format="json")
        self.assertIn(generic.status_code, (400, 401))
        self.assertNotIn("access", generic.data)
        self.assertEqual(self.refresh(pair, client_id="another-app").status_code, 401)
        self.assertEqual(self.refresh(pair).status_code, 200)

    @skipUnless(connection.vendor == "postgresql", "requires PostgreSQL row locking")
    def test_two_pg_requests_for_same_generation_share_one_current_successor(self):
        pair = self.issue()
        barrier = Barrier(2, timeout=8)

        def attempt():
            close_old_connections()
            try:
                barrier.wait()
                response = self.refresh(pair)
                return response.status_code, response.data
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=2) as executor:
            requests = [executor.submit(attempt) for _ in range(2)]
            (first_status, first), (second_status, second) = [request.result(timeout=15) for request in requests]
        self.assertEqual((first_status, second_status), (200, 200))
        self.assertEqual(first["refresh"], second["refresh"])
        self.assertEqual(first["refresh_request_id"], second["refresh_request_id"])
        self.assertNotEqual(first["refresh"], pair["refresh"])
        rows = SmartHomeRefreshCredential.objects.all()
        self.assertEqual(rows.count(), 2)
        self.assertEqual(rows.filter(consumed_at__isnull=True).count(), 1)
        self.assertEqual(self.refresh(first).status_code, 200)

    def test_stale_canonical_retry_cannot_roll_back_current_generation(self):
        original = self.issue()
        next_pair = self.refresh(original).data
        newest = self.refresh(next_pair).data
        stale = self.refresh(original)
        self.assertEqual(stale.status_code, 409, stale.data)
        self.assertEqual(stale.data.get("error"), "refresh_retry_stale")
        self.assertNotIn("refresh", stale.data)
        self.assertEqual(self.refresh(newest).status_code, 200)

    def test_canonical_retry_past_grace_cannot_revoke_current_generation(self):
        original = self.issue()
        rotated = self.refresh(original)
        self.assertEqual(rotated.status_code, 200, rotated.data)
        SmartHomeRefreshCredential.objects.filter(consumed_at__isnull=False).update(
            consumed_at=timezone.now() - timedelta(seconds=16)
        )
        denial = self.refresh(original)
        self.assertEqual(denial.status_code, 409, denial.data)
        self.assertEqual(self.refresh(rotated.data).status_code, 200)

    def test_noncanonical_reuse_revokes_only_its_session_family(self):
        original = self.issue()
        independent = self.issue()
        self.assertEqual(original["session_context"], independent["session_context"])
        successor = self.refresh(original).data
        wrong_request_id = independent["refresh_request_id"]
        bad = self.refresh(original, request_id=wrong_request_id)
        self.assertEqual(bad.status_code, 401, bad.data)
        self.assertEqual(bad.data.get("error"), "invalid_refresh")
        self.assertEqual(self.refresh(successor).status_code, 401)
        self.assertEqual(SmartHomeRefreshFamily.objects.filter(revoked_at__isnull=False).count(), 1)
        self.assertEqual(self.refresh(independent).status_code, 200)

    def test_authoritative_outage_leaves_generation_usable_and_grants_recompute(self):
        original = self.issue()
        self.directory.return_value = Mock(status_code=503)
        failure = self.refresh(original)
        self.assertEqual(failure.status_code, 503, failure.data)
        self.assertNotIn("refresh", failure.data)
        self.assertIsNone(SmartHomeRefreshCredential.objects.get().consumed_at)
        self.publish_tenants(self.tenant)
        replacement = User.objects.create_user(email="independent-new-owner@example.test", is_active=True)
        self.organization.owner = replacement
        self.organization.save(update_fields=["owner"])
        renewed = self.refresh(original)
        self.assertEqual(renewed.status_code, 200, renewed.data)
        self.assertEqual(renewed.data["session_context"], original["session_context"])
        claims = self.decode(renewed.data["access"])
        self.assertEqual(claims["permissions"], [])
        self.assertEqual((claims["sub"], claims["organization_id"], claims["tenant_id"]),
                         (str(self.user.pk), str(self.organization.pk), str(self.tenant)))

    def test_switching_active_tenants_cannot_reissue_cross_scope_or_replay_cached_auth(self):
        original = self.issue()
        successor = self.refresh(original).data
        other_tenant = uuid4()
        self.publish_tenants(self.tenant, other_tenant)
        self.member.active_tenant_id = other_tenant
        self.member.save(update_fields=["active_tenant_id"])
        for pair in (original, successor):
            denied = self.refresh(pair)
            self.assertEqual(denied.status_code, 401, denied.data)
            self.assertNotIn("access", denied.data)
        replacement = self.issue()
        self.assertNotEqual(original["session_context"], replacement["session_context"])
        self.assertEqual(self.decode(replacement["access"])["tenant_id"], str(other_tenant))

    def test_revoke_via_ancestor_prevents_grace_replay_and_keeps_other_family(self):
        original = self.issue()
        independent = self.issue()
        successor = self.refresh(original).data
        revoke = self.client.post(reverse("smart_home_resource_revoke"), {
            "client_id": SMART_HOME_CLIENT_ID, "refresh": original["refresh"],
        }, format="json")
        self.assertEqual(revoke.status_code, 200, revoke.data)
        self.assertEqual(revoke.data, {"revoked": True})
        self.assertEqual(self.refresh(original).status_code, 401)
        self.assertEqual(self.refresh(successor).status_code, 401)
        self.assertEqual(self.refresh(independent).status_code, 200)

    def test_sso_browser_logout_invalidates_bound_refresh_family(self):
        browser = Client(enforce_csrf_checks=True)
        original = self.issue(central_browser=browser)
        self.assertTrue(SmartHomeRefreshFamily.objects.get().browser_session_key)
        renewed = self.refresh(original)
        self.assertEqual(renewed.status_code, 200, renewed.data)
        logout = browser.post(reverse("sso_browser_logout"), {
            "csrfmiddlewaretoken": browser.cookies["csrftoken"].value,
        }, HTTP_ORIGIN="https://sso.arnatech.id")
        self.assertEqual(logout.status_code, 302)
        denial = self.refresh(renewed.data)
        self.assertEqual(denial.status_code, 401, denial.data)
        self.assertIsNotNone(SmartHomeRefreshFamily.objects.get().revoked_at)

    def test_near_deadline_access_and_refresh_share_absolute_family_limit(self):
        original = self.issue()
        deadline = timezone.now() + timedelta(seconds=90)
        SmartHomeRefreshFamily.objects.update(expires_at=deadline)
        renewed = self.refresh(original)
        self.assertEqual(renewed.status_code, 200, renewed.data)
        claims = self.decode(renewed.data["access"])
        self.assertLessEqual(claims["exp"], int(deadline.timestamp()))
        self.assertLessEqual(renewed.data["refresh_expires_in"], 90)
        self.assertEqual(SmartHomeRefreshFamily.objects.get().expires_at, deadline)
        SmartHomeRefreshFamily.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.refresh(renewed.data).status_code, 401)
        self.issue()
        self.assertEqual(SmartHomeRefreshFamily.objects.count(), 1)
        self.assertEqual(SmartHomeRefreshCredential.objects.count(), 1)
