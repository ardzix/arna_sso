from uuid import uuid4

from django.contrib.admin.models import ADDITION, LogEntry
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import TestCase
from django.urls import reverse
from rest_framework_simplejwt.tokens import UntypedToken

from authentication.models import ServiceAccount


class ServiceAccountAdminTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser(
            email="service-admin@example.test", password="local-admin-test", is_active=True,
        )
        self.client.force_login(self.admin)
        self.add_url = reverse("admin:authentication_serviceaccount_add")
        self.organization_id = uuid4()
        self.data = {
            "name": "Wedding Runtime",
            "client_id": "wedding-runtime-test",
            "organization_id": str(self.organization_id),
            "tenant_id": "",
            "audiences": '["storage"]',
            "scopes": '["storage.event_media.upload", "storage.event_media.read"]',
            "is_active": "on",
            "_save": "Save",
        }

    def test_admin_generated_secret_works_with_service_token_and_is_shown_once(self):
        response = self.client.post(self.add_url, self.data)
        self.assertContains(response, "Service account created")
        self.assertContains(response, "Copy to clipboard")
        self.assertContains(response, "Download JSON")
        self.assertContains(response, "authentication/service_account_credentials.js")
        self.assertIn("no-store", response.headers["Cache-Control"])
        secret = response.context["client_secret"]
        self.assertGreaterEqual(len(secret), 64)

        service = ServiceAccount.objects.get(client_id=self.data["client_id"])
        self.assertEqual(response.context["service_id"], service.pk)
        self.assertEqual(service.organization_id, self.organization_id)
        self.assertNotEqual(service.client_secret_hash, secret)
        self.assertTrue(service.check_client_secret(secret))
        log = LogEntry.objects.get(action_flag=ADDITION, object_id=str(service.pk))
        self.assertNotIn(secret, log.get_change_message())

        change_url = reverse("admin:authentication_serviceaccount_change", args=[service.pk])
        for url in (change_url, self.add_url, reverse("admin:authentication_serviceaccount_changelist")):
            with self.subTest(url=url):
                page = self.client.get(url)
                self.assertNotContains(page, secret)
                self.assertNotContains(page, service.client_secret_hash)

        result = self.client.post(reverse("service_token"), {
            "client_id": service.client_id, "client_secret": secret, "audience": "storage",
        }, content_type="application/json")
        self.assertEqual(result.status_code, 200)
        token = UntypedToken(result.json()["access"])
        self.assertEqual(token["service_id"], str(service.pk))
        self.assertEqual(token["org_id"], str(self.organization_id))
        self.assertEqual(token["aud"], "storage")
        self.assertEqual(token["scopes"], ["storage.event_media.upload", "storage.event_media.read"])

        result = self.client.post(change_url, {**self.data, "name": "Updated runtime"})
        self.assertEqual(result.status_code, 302)
        service.refresh_from_db()
        self.assertEqual(service.name, "Updated runtime")
        self.assertTrue(service.check_client_secret(secret))

    def test_admin_validates_audiences_and_scopes_before_creation(self):
        for field, value in (("audiences", "[]"), ("audiences", '"storage"'), ("scopes", "[1]")):
            with self.subTest(field=field, value=value):
                response = self.client.post(self.add_url, {**self.data, field: value})
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.context["adminform"].form.errors.get(field))
        self.assertFalse(ServiceAccount.objects.exists())

    def test_staff_with_change_permission_only_cannot_issue_credentials(self):
        staff = get_user_model().objects.create_user(
            email="service-editor@example.test", password="local-staff-test", is_staff=True, is_active=True,
        )
        staff.user_permissions.add(Permission.objects.get(
            content_type__app_label="authentication", codename="change_serviceaccount",
        ))
        self.client.force_login(staff)
        self.assertEqual(self.client.post(self.add_url, self.data).status_code, 403)
        self.assertFalse(ServiceAccount.objects.exists())
