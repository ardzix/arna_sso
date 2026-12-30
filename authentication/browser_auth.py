"""Fresh interactive authentication evidence, never minted by refresh or a BFF."""
from django.utils import timezone
from django.utils.crypto import salted_hmac


def remember_fingerprint(user):
    material = "|".join((user.get_session_auth_hash(), user.mfa_secret or "", str(bool(user.mfa_enabled))))
    return salted_hmac("arna.sso.remember.v1", material).hexdigest()


def stamp_browser_auth(access, user):
    # Deliberately stamp only the access instance returned after a completed
    # login. Adding these claims in get_token() would also mark refresh/BFF use.
    from .remember_me import get_browser_generation
    if access.get("token_type") != "access" or not user.is_active:
        raise ValueError("Interactive evidence requires an active human access token.")
    access["browser_auth_at"] = int(timezone.now().timestamp())
    access["browser_auth_fingerprint"] = remember_fingerprint(user)
    access["browser_auth_generation"] = get_browser_generation(user.pk)
    return str(access)


def interactive_login_payload(user, *, offer_phone_enrollment=False):
    from .phone_policy import has_verified_phone
    from .serializers import MyTokenObtainPairSerializer

    refresh = MyTokenObtainPairSerializer.get_token(user)
    access = refresh.access_token
    payload = {"refresh": str(refresh), "access": stamp_browser_auth(access, user)}
    if offer_phone_enrollment is True and not has_verified_phone(user):
        from .phone_enrollment import phone_enrollment_response

        payload.update(phone_enrollment_response(user, generation=access["browser_auth_generation"]))
    return payload
