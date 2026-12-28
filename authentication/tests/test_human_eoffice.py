import jwt
from django.conf import settings
from rest_framework.test import APITestCase

from authentication.serializers import MyTokenObtainPairSerializer
from authentication.tests import test_device_iam
from iam.effective import EOFFICE_PERMISSIONS
from iam.models import Permission, UserRole


class HumanEOfficeTests(APITestCase):
    setUp = test_device_iam.DeviceIAMTests.setUp
    pair = test_device_iam.DeviceIAMTests.pair

    def exchange(self, raw, audience="arna-eoffice"):
        self.client.force_authenticate(user=None)
        return self.client.post(
            "/api/v1/devices/resource-token/",
            {"audience": audience},
            format="json",
            HTTP_AUTHORIZATION="Bearer " + raw,
        )

    def subject(self, user):
        return str(MyTokenObtainPairSerializer.get_token(user).access_token)

    def claims(self, response):
        self.assertEqual(response.status_code, 200, response.data)
        return jwt.decode(
            response.data["access_token"],
            settings.SIMPLE_JWT["VERIFYING_KEY"],
            algorithms=["RS256"],
            issuer=settings.DEVICE_TOKEN_ISSUER,
            audience="arna-eoffice",
        )

    def test_only_scoped_human_resource_claims_are_issued_for_the_active_workspace(self):
        response = self.exchange(self.subject(self.owner))
        claims = self.claims(response)
        self.assertEqual(claims["token_type"], "resource_access")
        self.assertEqual(claims["principal_type"], "user")
        self.assertEqual(claims["organization_id"], str(self.org.pk))
        self.assertEqual(claims["tenant_id"], str(self.tenant))
        self.assertEqual(set(claims["permissions"]), EOFFICE_PERMISSIONS)
        self.assertIn(
            self.exchange(response.data["access_token"], "arna-operations").status_code,
            (401, 403),
        )

    def test_member_needs_an_explicit_grant_which_can_be_revoked(self):
        subject = self.subject(self.staff)
        self.assertEqual(self.exchange(subject).status_code, 403)
        approval = Permission.objects.get(organization=self.org, name="eoffice.approve")
        self.role.permissions.add(approval)
        UserRole.objects.create(organization_member=self.staff_member, role=self.role)
        self.assertEqual(self.claims(self.exchange(subject))["permissions"], ["eoffice.approve"])
        self.role.permissions.remove(approval)
        self.assertEqual(self.exchange(subject).status_code, 403)

    def test_device_cannot_get_eoffice_resource(self):
        self.assertEqual(self.exchange(self.pair()["access_token"]).status_code, 403)

    def test_active_workspace_is_required(self):
        self.lookup.return_value.json.return_value = {"results": []}
        self.assertEqual(self.exchange(self.subject(self.owner)).status_code, 400)
