import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("authentication", "0020_remember_browser_sessions")]

    operations = [
        migrations.AddField(
            model_name="user",
            name="otp_purpose",
            field=models.CharField(blank=True, default="", max_length=32),
        ),
        migrations.AddField(
            model_name="user",
            name="otp_recipient",
            field=models.CharField(blank=True, default="", max_length=254),
        ),
        migrations.AddField(
            model_name="user",
            name="otp_failed_attempts",
            field=models.PositiveSmallIntegerField(default=0),
        ),
        migrations.CreateModel(
            name="PhoneEnrollment",
            fields=[
                ("user", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, primary_key=True,
                                              serialize=False, to=settings.AUTH_USER_MODEL)),
                ("token_hash", models.CharField(max_length=64, null=True, unique=True)),
                ("expires_at", models.DateTimeField()),
                ("fingerprint", models.CharField(max_length=64)),
                ("generation", models.PositiveBigIntegerField()),
                ("interactive", models.BooleanField()),
                ("pending_phone", models.CharField(blank=True, default="", max_length=15)),
                ("otp_digest", models.CharField(blank=True, default="", max_length=64)),
                ("otp_expires_at", models.DateTimeField(null=True)),
                ("attempts", models.PositiveSmallIntegerField(default=0)),
                ("last_sent_at", models.DateTimeField(null=True)),
                ("send_window_started_at", models.DateTimeField(null=True)),
                ("send_count", models.PositiveSmallIntegerField(default=0)),
            ],
        ),
        migrations.CreateModel(
            name="PhoneEnrollmentDeliveryBucket",
            fields=[
                ("phone_hash", models.CharField(max_length=64, primary_key=True, serialize=False)),
                ("window_started_at", models.DateTimeField()),
                ("send_count", models.PositiveSmallIntegerField(default=0)),
            ],
        ),
    ]
