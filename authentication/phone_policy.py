"""Phone number format and verified identity for optional enrollment."""
import re

from .libs.utils import normalize_phone_number


def canonical_phone_number(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9+(). -]{1,32}", value):
        return None
    phone = normalize_phone_number(value)
    return phone if phone and len(phone) <= 15 else None


def has_verified_phone(user):
    phone = canonical_phone_number(user.phone_number)
    return bool(user.phone_verified and phone and phone == user.phone_number)
