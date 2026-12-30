import uuid
import hashlib
import secrets
import pyotp
from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin, BaseUserManager
from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone
from urllib.parse import urlparse
from .redirect_policy import is_http_loopback_redirect

class UserManager(BaseUserManager):
    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError('The Email field must be set')
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)

        if extra_fields.get('is_staff') is not True:
            raise ValueError('Superuser must have is_staff=True.')
        if extra_fields.get('is_superuser') is not True:
            raise ValueError('Superuser must have is_superuser=True.')

        return self.create_user(email, password, **extra_fields)

class User(AbstractBaseUser, PermissionsMixin):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(unique=True)
    is_active = models.BooleanField(default=False)
    is_staff = models.BooleanField(default=False)
    date_joined = models.DateTimeField(default=timezone.now)
    mfa_enabled = models.BooleanField(default=False)
    profile_data = models.JSONField(null=True, blank=True)
    mfa_secret = models.CharField(max_length=32, null=True, blank=True)
    otp = models.CharField(max_length=6, null=True, blank=True)
    otp_expiration = models.DateTimeField(null=True, blank=True)
    last_otp_sent = models.DateTimeField(null=True, blank=True)  # Tracks last OTP sent time
    phone_number = models.CharField(max_length=20, null=True, blank=True, unique=True)
    phone_verified = models.BooleanField(default=False)
    pending_phone = models.CharField(max_length=20, null=True, blank=True)

    objects = UserManager()

    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = []

    def __str__(self):
        return self.email

    def get_by_natural_key(self, email):
        return self.get(email=email)

    def generate_mfa_secret(self):
        """Start enrollment without changing the account's active factor."""
        from .mfa import begin_enrollment
        return begin_enrollment(self.pk)

    def verify_mfa(self, token):
        """Verify the provided MFA token."""
        totp = pyotp.TOTP(self.mfa_secret)
        return totp.verify(token)

    @property
    def username(self):
        """
        Alias for email, required by some third-party apps (like django-passkeys)
        that expect a 'username' attribute.
        """
        return self.email

    def get_full_name(self):
        """Return the email as the full name."""
        return self.email

    def get_short_name(self):
        """Return the email as the short name."""
        return self.email


class MFAState(models.Model):
    """Shared enrollment, attempt and replay state; never exposed in user APIs."""
    user = models.OneToOneField(User, primary_key=True, on_delete=models.CASCADE)
    pending_secret = models.CharField(max_length=32, blank=True, default="")
    pending_expires_at = models.DateTimeField(null=True, blank=True)
    window_started_at = models.DateTimeField(default=timezone.now)
    attempts = models.PositiveIntegerField(default=0)
    last_counter = models.BigIntegerField(default=-1)
    secret_fingerprint = models.CharField(max_length=64, blank=True, default="")


class MFAConsumedChallenge(models.Model):
    challenge_hash = models.CharField(max_length=64, primary_key=True)
    expires_at = models.DateTimeField(db_index=True)


class MFAInvalidAttemptBucket(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    window_started_at = models.DateTimeField(default=timezone.now)
    attempts = models.PositiveIntegerField(default=0)


class CorsAllowedOrigin(models.Model):
    origin = models.CharField(max_length=255, unique=True)
    is_active = models.BooleanField(default=True)
    notes = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("origin",)
        verbose_name = "CORS Allowed Origin"
        verbose_name_plural = "CORS Allowed Origins"

    @staticmethod
    def _is_valid_origin(value: str) -> bool:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"}:
            return False
        if not parsed.netloc:
            return False
        if parsed.path not in {"", "/"}:
            return False
        if parsed.params or parsed.query or parsed.fragment:
            return False
        return True

    def clean(self):
        origin = (self.origin or "").strip().rstrip("/")
        if not self._is_valid_origin(origin):
            raise ValidationError(
                {
                    "origin": (
                        "Invalid origin format. Use scheme + host only, e.g. "
                        "'https://app.example.com' (optional port allowed)."
                    )
                }
            )
        self.origin = origin

    def save(self, *args, **kwargs):
        self.origin = (self.origin or "").strip().rstrip("/")
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.origin} ({'active' if self.is_active else 'inactive'})"


class SSOAllowedRedirectURI(models.Model):
    client_id = models.CharField(max_length=120)
    redirect_uri = models.URLField(max_length=500)
    is_active = models.BooleanField(default=True)
    notes = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("client_id", "redirect_uri")
        unique_together = ("client_id", "redirect_uri")
        verbose_name = "SSO Allowed Redirect URI"
        verbose_name_plural = "SSO Allowed Redirect URIs"

    @staticmethod
    def _is_valid_redirect_uri(value: str) -> bool:
        parsed = urlparse(value)
        if parsed.scheme != "https" and not is_http_loopback_redirect(value):
            return False
        if not parsed.netloc:
            return False
        if "*" in parsed.netloc:
            return False
        if parsed.fragment:
            return False
        return True

    def clean(self):
        redirect_uri = (self.redirect_uri or "").strip()
        if not self._is_valid_redirect_uri(redirect_uri):
            raise ValidationError(
                {
                    "redirect_uri": (
                        "Invalid redirect URI. Use an exact HTTPS URL or an HTTP "
                        "localhost/127.0.0.1 development callback, without wildcards or fragments, e.g. "
                        "'https://sales.example.com/auth/callback'."
                    )
                }
            )
        self.redirect_uri = redirect_uri
        self.client_id = (self.client_id or "").strip()

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.client_id} -> {self.redirect_uri}"


class ServiceAccount(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    client_id = models.CharField(max_length=120, unique=True)
    client_secret_hash = models.CharField(max_length=255)
    organization_id = models.UUIDField(null=True, blank=True)
    tenant_id = models.UUIDField(null=True, blank=True)
    scopes = models.JSONField(default=list, blank=True)
    audiences = models.JSONField(default=list, blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                check=models.Q(tenant_id__isnull=True) | models.Q(organization_id__isnull=False),
                name="service_tenant_requires_org",
            )
        ]

    def set_client_secret(self, raw_secret):
        self.client_secret_hash = make_password(raw_secret)

    def check_client_secret(self, raw_secret):
        return check_password(raw_secret, self.client_secret_hash)

    def __str__(self):
        return self.name


class TrustedRegistration(models.Model):
    """Idempotency receipt for service attestations, not membership or login proof."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    service = models.ForeignKey(ServiceAccount, on_delete=models.PROTECT)
    proof_hash = models.CharField(max_length=64)
    payload_hash = models.CharField(max_length=64)
    user = models.ForeignKey(User, on_delete=models.PROTECT)
    user_created = models.BooleanField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("service", "proof_hash"), name="trusted_registration_service_proof")]


class SSOAuthorizationCode(models.Model):
    CODE_CHALLENGE_METHODS = (
        ("S256", "S256"),
        ("plain", "plain"),
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code_hash = models.CharField(max_length=64, unique=True)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="sso_auth_codes")
    client_id = models.CharField(max_length=120)
    redirect_uri = models.URLField(max_length=500)
    code_challenge = models.CharField(max_length=128)
    code_challenge_method = models.CharField(
        max_length=10,
        choices=CODE_CHALLENGE_METHODS,
        default="S256",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    browser_session_key = models.CharField(max_length=40, blank=True, default="")

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(fields=("client_id", "redirect_uri")),
            models.Index(fields=("expires_at",)),
        ]

    @staticmethod
    def hash_code(code):
        return hashlib.sha256(code.encode("utf-8")).hexdigest()

    @classmethod
    def create_for_user(
        cls,
        *,
        user,
        client_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        expires_at,
        browser_session_key="",
    ):
        code = secrets.token_urlsafe(48)
        instance = cls.objects.create(
            code_hash=cls.hash_code(code),
            user=user,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            expires_at=expires_at,
            browser_session_key=browser_session_key,
        )
        return code, instance

    def is_expired(self):
        return self.expires_at <= timezone.now()

    def is_used(self):
        return self.used_at is not None

    def mark_used(self):
        self.used_at = timezone.now()
        self.save(update_fields=["used_at"])

    def __str__(self):
        return f"{self.client_id} -> {self.redirect_uri}"


class SSOAppSession(models.Model):
    credential_hash = models.CharField(max_length=64, primary_key=True)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    client_id = models.CharField(max_length=120)
    browser_session_key = models.CharField(max_length=40)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)


class UserBrowserSecurityState(models.Model):
    """A revocation generation also invalidates legacy central browser sessions."""
    user = models.OneToOneField(User, primary_key=True, on_delete=models.CASCADE)
    generation = models.PositiveBigIntegerField(default=0)


class RememberBrowserFamily(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    fingerprint = models.CharField(max_length=64)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(db_index=True)
    last_used_at = models.DateTimeField(default=timezone.now)
    revoked_at = models.DateTimeField(null=True, blank=True)


class RememberBrowserCredential(models.Model):
    credential_hash = models.CharField(max_length=64, primary_key=True)
    family = models.ForeignKey(RememberBrowserFamily, on_delete=models.CASCADE)
    consumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("family",), condition=models.Q(consumed_at__isnull=True),
                                              name="remember_one_live_credential")]


class RememberBrowserBinding(models.Model):
    """Retained after Django expires a session so logout can revoke its family."""
    browser_session_key = models.CharField(max_length=40, primary_key=True)
    family = models.ForeignKey(RememberBrowserFamily, on_delete=models.CASCADE)


class RememberLoginProofUse(models.Model):
    proof_hash = models.CharField(max_length=64, primary_key=True)
    expires_at = models.DateTimeField(db_index=True)


class SmartHomeRefreshFamily(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    organization = models.ForeignKey("organization.Organization", on_delete=models.CASCADE)
    member = models.ForeignKey("organization.OrganizationMember", on_delete=models.CASCADE)
    tenant_id = models.UUIDField()
    redirect_uri = models.URLField(max_length=500)
    browser_session_key = models.CharField(max_length=40, blank=True, default="")
    expires_at = models.DateTimeField(db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)


class SmartHomeRefreshCredential(models.Model):
    credential_hash = models.CharField(max_length=64, primary_key=True)
    request_id_hash = models.CharField(max_length=64)
    family = models.ForeignKey(SmartHomeRefreshFamily, on_delete=models.CASCADE)
    consumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["family"], condition=models.Q(consumed_at__isnull=True),
                                               name="smart_home_one_refresh_per_family")]


class DeviceRegistration(models.Model):
    """A tenant-bound machine identity approved by an organization member."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client_id = models.CharField(max_length=120, unique=True)
    display_name = models.CharField(max_length=120)
    organization = models.ForeignKey("organization.Organization", on_delete=models.CASCADE)
    tenant_id = models.UUIDField()
    audience = models.CharField(max_length=120)
    scopes = models.JSONField(default=list, blank=True)
    public_key_thumbprint = models.CharField(max_length=128, blank=True)
    is_active = models.BooleanField(default=True)
    approved_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    credential_version = models.PositiveIntegerField(default=1)
    approved_at = models.DateTimeField(null=True, blank=True)
    last_seen_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [models.Index(fields=("organization", "tenant_id", "is_active"))]

    def __str__(self):
        return f"{self.display_name} ({self.client_id})"


class DeviceAuthorizationGrant(models.Model):
    """Short-lived, one-time device authorization request used by the OAuth device flow."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    device_code_hash = models.CharField(max_length=64, unique=True)
    user_code_hash = models.CharField(max_length=64, unique=True)
    client_id = models.CharField(max_length=120, db_index=True)
    device_name = models.CharField(max_length=120)
    tenant_id = models.UUIDField(null=True, blank=True)
    requested_organization_id = models.UUIDField(null=True, blank=True)
    audience = models.CharField(max_length=120)
    scopes = models.JSONField(default=list, blank=True)
    public_key_thumbprint = models.CharField(max_length=128, blank=True)
    expires_at = models.DateTimeField(db_index=True)
    interval_seconds = models.PositiveIntegerField(default=5)
    last_polled_at = models.DateTimeField(null=True, blank=True)
    approved_registration = models.ForeignKey(DeviceRegistration, null=True, blank=True, on_delete=models.SET_NULL)
    approved_registration_version = models.PositiveIntegerField(null=True, blank=True)
    approved_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    approved_at = models.DateTimeField(null=True, blank=True)
    denied_at = models.DateTimeField(null=True, blank=True)
    consumed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @staticmethod
    def hash_secret(value):
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def is_expired(self):
        return self.expires_at <= timezone.now()


class DeviceRefreshCredential(models.Model):
    """Rotating opaque refresh credential for a device registration."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    token_hash = models.CharField(max_length=64, unique=True)
    registration = models.ForeignKey(DeviceRegistration, on_delete=models.CASCADE, related_name="refresh_credentials")
    credential_version = models.PositiveIntegerField(default=1)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @staticmethod
    def hash_secret(value):
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def is_valid(self):
        return (self.used_at is None and self.revoked_at is None
                and self.expires_at > timezone.now() and self.registration.is_active
                and self.credential_version == self.registration.credential_version)


class DeviceProofReplay(models.Model):
    """Shared replay protection across SSO replicas for verified DPoP proofs."""

    proof_hash = models.CharField(max_length=64, primary_key=True)
    expires_at = models.DateTimeField(db_index=True)


class PhoneEnrollment(models.Model):
    """One restricted enrollment per user, with request limits retained across logins."""

    user = models.OneToOneField(User, on_delete=models.CASCADE, primary_key=True)
    token_hash = models.CharField(max_length=64, unique=True, null=True)
    expires_at = models.DateTimeField()
    fingerprint = models.CharField(max_length=64)
    generation = models.PositiveBigIntegerField()
    pending_phone = models.CharField(max_length=15, blank=True, default="")
    otp_digest = models.CharField(max_length=64, blank=True, default="")
    otp_expires_at = models.DateTimeField(null=True)
    attempts = models.PositiveSmallIntegerField(default=0)
    last_sent_at = models.DateTimeField(null=True)
    send_window_started_at = models.DateTimeField(null=True)
    send_count = models.PositiveSmallIntegerField(default=0)


class PhoneEnrollmentDeliveryBucket(models.Model):
    """Shared delivery limit for a destination across accounts and replicas."""

    phone_hash = models.CharField(max_length=64, primary_key=True)
    window_started_at = models.DateTimeField()
    send_count = models.PositiveSmallIntegerField(default=0)


class AccountIdentityChange(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE, primary_key=True)
    kind = models.CharField(max_length=5)
    destination = models.CharField(max_length=254)
    browser_hash = models.CharField(max_length=64)
    otp_digest = models.CharField(max_length=64)
    expires_at = models.DateTimeField()
    last_sent_at = models.DateTimeField()
    window_started_at = models.DateTimeField()
    send_count = models.PositiveSmallIntegerField(default=1)
    attempts = models.PositiveSmallIntegerField(default=0)
