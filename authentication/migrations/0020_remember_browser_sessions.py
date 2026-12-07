import uuid

from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion
import django.utils.timezone


class Migration(migrations.Migration):
    dependencies = [("authentication", "0019_smart_home_refresh")]
    operations = [
        migrations.CreateModel(name="UserBrowserSecurityState", fields=[
            ("user", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, primary_key=True, serialize=False, to=settings.AUTH_USER_MODEL)),
            ("generation", models.PositiveBigIntegerField(default=0)),
        ]),
        migrations.CreateModel(name="RememberBrowserFamily", fields=[
            ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
            ("fingerprint", models.CharField(max_length=64)),
            ("created_at", models.DateTimeField(default=django.utils.timezone.now)),
            ("expires_at", models.DateTimeField(db_index=True)),
            ("last_used_at", models.DateTimeField(default=django.utils.timezone.now)),
            ("revoked_at", models.DateTimeField(blank=True, null=True)),
            ("user", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to=settings.AUTH_USER_MODEL)),
        ]),
        migrations.CreateModel(name="RememberBrowserCredential", fields=[
            ("credential_hash", models.CharField(max_length=64, primary_key=True, serialize=False)),
            ("consumed_at", models.DateTimeField(blank=True, null=True)),
            ("family", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="authentication.rememberbrowserfamily")),
        ], options={"constraints": [models.UniqueConstraint(fields=("family",), condition=models.Q(consumed_at__isnull=True), name="remember_one_live_credential")]}),
        migrations.CreateModel(name="RememberBrowserBinding", fields=[
            ("browser_session_key", models.CharField(max_length=40, primary_key=True, serialize=False)),
            ("family", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="authentication.rememberbrowserfamily")),
        ]),
        migrations.CreateModel(name="RememberLoginProofUse", fields=[
            ("proof_hash", models.CharField(max_length=64, primary_key=True, serialize=False)),
            ("expires_at", models.DateTimeField(db_index=True)),
        ]),
    ]
