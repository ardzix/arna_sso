from uuid import uuid4

from django.core.cache import cache
from django.urls import reverse
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import UntypedToken

from authentication.models import ServiceAccount


class EOfficeArchiveServiceTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.account = ServiceAccount(
            name="Archive fixture", client_id="eoffice-archive-fixture",
            organization_id=uuid4(), tenant_id=uuid4(),
            audiences=["storage"], scopes=["storage.eoffice_archive.read"],
        )
        self.account.set_client_secret("synthetic-secret")
        self.account.save()

    def request_token(self, **extra):
        return self.client.post(reverse("service_token"), {
            "client_id": self.account.client_id, "client_secret": "synthetic-secret",
            "audience": "storage", **extra,
        }, format="json")

    def test_dedicated_token_binds_registered_workspace(self):
        response = self.request_token(tenant_id=str(uuid4()), org_id=str(uuid4()))
        self.assertEqual(response.status_code, 200, response.data)
        token = UntypedToken(response.data["access"])
        self.assertEqual(token["tenant_id"], str(self.account.tenant_id))
        self.assertEqual(token["org_id"], str(self.account.organization_id))
        self.assertEqual(token["token_type"], "service")
        self.assertEqual(response.data["expires_in"], 300)

    def test_unscoped_or_mixed_credentials_cannot_reach_archive(self):
        tenant = self.account.tenant_id
        ServiceAccount.objects.filter(pk=self.account.pk).update(tenant_id=None)
        self.assertEqual(self.request_token().status_code, 400)
        ServiceAccount.objects.filter(pk=self.account.pk).update(
            tenant_id=tenant, scopes=["storage.eoffice_archive.read", "storage.files.read"],
        )
        self.assertEqual(self.request_token().status_code, 400)
