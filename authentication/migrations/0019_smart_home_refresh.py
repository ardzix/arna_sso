import uuid

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("authentication", "0018_app_browser_sessions"),
        ("organization", "0005_organizationmember_active_tenant_id"),
    ]
    operations = [
        migrations.CreateModel(
            name="SmartHomeRefreshFamily",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("tenant_id", models.UUIDField()),
                ("redirect_uri", models.URLField(max_length=500)),
                ("browser_session_key", models.CharField(blank=True, default="", max_length=40)),
                ("expires_at", models.DateTimeField(db_index=True)),
                ("revoked_at", models.DateTimeField(blank=True, null=True)),
                ("member", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="organization.organizationmember")),
                ("organization", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="organization.organization")),
                ("user", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name="SmartHomeRefreshCredential",
            fields=[
                ("credential_hash", models.CharField(max_length=64, primary_key=True, serialize=False)),
                ("request_id_hash", models.CharField(max_length=64)),
                ("consumed_at", models.DateTimeField(blank=True, null=True)),
                ("family", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="authentication.smarthomerefreshfamily")),
            ],
            options={"constraints": [models.UniqueConstraint(condition=models.Q(consumed_at__isnull=True),
                                                              fields=("family",), name="smart_home_one_refresh_per_family")]},
        ),
    ]
