"""Shared policy for human authentication and phone enrollment."""
import re

from django.conf import settings

from .libs.utils import normalize_phone_number


def canonical_phone_number(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9+(). -]{1,32}", value):
        return None
    phone = normalize_phone_number(value)
    return phone if phone and len(phone) <= 15 else None


def phone_verification_required(user):
    phone = canonical_phone_number(user.phone_number)
    return settings.SSO_REQUIRE_VERIFIED_PHONE and not (
        user.phone_verified and phone and phone == user.phone_number
    )
