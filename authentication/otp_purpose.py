"""Bind legacy OTPs to the operation and recipient that requested delivery."""
from datetime import timedelta

from django.conf import settings
from django.utils.crypto import constant_time_compare
from django.utils.timezone import now


EMAIL_ACTIVATION = "email_activation"
PASSWORD_RESET = "password_reset"
WA_LINK = "wa_link"
WA_REGISTER = "wa_register"
WA_LOGIN = "wa_login"
OTP_FIELDS = (
    "otp", "otp_expiration", "otp_purpose", "otp_recipient",
    "otp_failed_attempts", "pending_phone",
)
MAX_OTP_ATTEMPTS = 5


def set_otp(user, otp, *, purpose, recipient):
    sent_at = now()
    user.otp = otp
    user.otp_expiration = sent_at + timedelta(minutes=10)
    user.last_otp_sent = sent_at
    user.otp_purpose = purpose
    user.otp_recipient = recipient
    user.otp_failed_attempts = 0
    user.pending_phone = recipient if purpose == WA_LINK else None


def otp_pending(user, *, purpose, recipient, allow_legacy=True):
    if (not user.otp or not user.otp_expiration or user.otp_expiration <= now()
            or user.otp_failed_attempts >= MAX_OTP_ATTEMPTS):
        return False
    if user.otp_purpose == purpose and user.otp_recipient == recipient:
        return True
    return (allow_legacy and not getattr(settings, "SSO_REQUIRE_VERIFIED_PHONE", False)
            and not user.otp_purpose and not user.otp_recipient)


def matches_otp(user, otp, *, purpose, recipient):
    """Call under a user row lock and clear the challenge before releasing it."""
    if not isinstance(otp, str) or not otp_pending(user, purpose=purpose, recipient=recipient):
        return False
    if constant_time_compare(user.otp, otp):
        return True
    user.otp_failed_attempts += 1
    user.save(update_fields=["otp_failed_attempts"])
    return False


def clear_otp(user):
    user.otp = None
    user.otp_expiration = None
    user.otp_purpose = ""
    user.otp_recipient = ""
    user.otp_failed_attempts = 0
    user.pending_phone = None
