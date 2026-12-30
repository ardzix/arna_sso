"""Revocable remembered browsers; the browser receives only random opaque secrets."""
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import re
import secrets

from django.contrib.sessions.backends.db import SessionStore
from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from rest_framework.exceptions import PermissionDenied

from .browser_auth import remember_fingerprint
from .phone_policy import phone_verification_required
from .models import (
    RememberBrowserBinding, RememberBrowserCredential, RememberBrowserFamily,
    RememberLoginProofUse, SSOAppSession, User, UserBrowserSecurityState,
)

REMEMBER_COOKIE = "__Host-arna_remember"
BROWSER_COOKIE = "__Host-arna_sso"
BROWSER_SECONDS = 8 * 3600
REMEMBER_SECONDS = 30 * 24 * 3600
REMEMBER_IDLE_SECONDS = 7 * 24 * 3600
RESTORE_RACE_SECONDS = 10
PROOF_SECONDS = 300
SECRET_PATTERN = re.compile(r"^[A-Za-z0-9_-]{64}$")
PROOF_ERROR = "Selesaikan login kembali sebelum menyimpan sesi browser."


def secret_hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def get_browser_generation(user_id):
    return UserBrowserSecurityState.objects.filter(user_id=user_id).values_list("generation", flat=True).first() or 0


def _locked_security_state(user):
    UserBrowserSecurityState.objects.get_or_create(user=user)
    return UserBrowserSecurityState.objects.select_for_update().get(user=user)


def consume_interactive_proof(user, token):
    """Caller holds an atomic transaction; all browser bootstrap proofs are one-use."""
    security = _locked_security_state(user)
    current_user = User.objects.select_for_update().filter(pk=user.pk).first()
    if current_user is None or not current_user.is_active:
        raise PermissionDenied(PROOF_ERROR)
    # JWTAuthentication may have loaded the account before a concurrent factor
    # or password change. The proof must match the locked current account.
    user.refresh_from_db()
    now = timezone.now()
    authenticated_at = token.get("browser_auth_at")
    generation = token.get("browser_auth_generation")
    fingerprint = token.get("browser_auth_fingerprint")
    jti = token.get("jti")
    if (type(authenticated_at) is not int or not 0 <= now.timestamp() - authenticated_at <= PROOF_SECONDS
            or type(generation) is not int or generation != security.generation
            or not isinstance(fingerprint, str) or not constant_time_compare(fingerprint, remember_fingerprint(user))
            or not isinstance(jti, str) or not jti or len(jti) > 255):
        raise PermissionDenied(PROOF_ERROR)
    proof_hash = secret_hash(f"{user.pk}:{jti}")
    if RememberLoginProofUse.objects.filter(pk=proof_hash).exists():
        raise PermissionDenied(PROOF_ERROR)
    RememberLoginProofUse.objects.create(proof_hash=proof_hash, expires_at=now + timedelta(seconds=PROOF_SECONDS))
    return security.generation


def create_browser_session(user, generation=None, deadline=None):
    now = timezone.now()
    lifetime = BROWSER_SECONDS if deadline is None else min(BROWSER_SECONDS, int((deadline - now).total_seconds()))
    if lifetime < 1:
        return None
    store = SessionStore()
    store["browser_user"] = str(user.pk)
    store["auth_fingerprint"] = remember_fingerprint(user)
    store["auth_fingerprint_version"] = 2
    store["browser_generation"] = get_browser_generation(user.pk) if generation is None else generation
    store.set_expiry(min(now + timedelta(seconds=BROWSER_SECONDS), deadline) if deadline else now + timedelta(seconds=BROWSER_SECONDS))
    store.create()
    return store


def _revoke_family(family, now=None):
    now = now or timezone.now()
    RememberBrowserFamily.objects.filter(pk=family.pk, revoked_at__isnull=True).update(revoked_at=now)
    keys = RememberBrowserBinding.objects.filter(family=family).values_list("browser_session_key", flat=True)
    SSOAppSession.objects.filter(browser_session_key__in=keys, revoked_at__isnull=True).update(revoked_at=now)
    Session.objects.filter(session_key__in=keys).delete()


@transaction.atomic
def revoke_family(family_id):
    family = RememberBrowserFamily.objects.select_for_update().filter(pk=family_id).first()
    if family:
        _revoke_family(family)


def family_is_valid(family, user, now=None):
    now = now or timezone.now()
    return (family.user_id == user.pk and user.is_active and family.revoked_at is None
            and family.expires_at > now
            and family.last_used_at > now - timedelta(seconds=REMEMBER_IDLE_SECONDS)
            and constant_time_compare(family.fingerprint, remember_fingerprint(user)))


def browser_session_valid(store, user):
    if not user.is_active or store.get("browser_user") != str(user.pk):
        return False
    version = store.get("auth_fingerprint_version", 1)
    expected = (salted_hmac("arna.sso.browser.v1", user.get_session_auth_hash() + (user.mfa_secret or "")).hexdigest()
                if version == 1 else remember_fingerprint(user))
    if (version not in (1, 2) or not constant_time_compare(store.get("auth_fingerprint", ""), expected)
            or store.get("browser_generation", 0) != get_browser_generation(user.pk)):
        return False
    binding = RememberBrowserBinding.objects.select_related("family").filter(browser_session_key=store.session_key).first()
    marker = store.get("remember_family")
    if marker and (binding is None or str(binding.family_id) != marker):
        return False
    if binding and not family_is_valid(binding.family, user):
        revoke_family(binding.family_id)
        return False
    return True


def set_browser_cookie(response, store):
    # The active session is deliberately a browser-session cookie. Remembering
    # the browser is a separate revocable credential with a longer lifetime.
    response.set_cookie(BROWSER_COOKIE, store.session_key, secure=True, httponly=True, samesite="Lax", path="/")


def set_remember_cookie(response, raw, expires_at):
    remaining = max(0, int((expires_at - timezone.now()).total_seconds()))
    response.set_cookie(REMEMBER_COOKIE, raw, max_age=remaining, secure=True, httponly=True, samesite="Lax", path="/")


def clear_browser_cookies(response):
    response.delete_cookie(BROWSER_COOKIE, path="/", samesite="Lax")
    response.delete_cookie(REMEMBER_COOKIE, path="/", samesite="Lax")


def issue_remember(user, store):
    now = timezone.now()
    family = RememberBrowserFamily.objects.create(user=user, fingerprint=remember_fingerprint(user),
                                                  created_at=now, last_used_at=now,
                                                  expires_at=now + timedelta(seconds=REMEMBER_SECONDS))
    raw = secrets.token_urlsafe(48)
    RememberBrowserCredential.objects.create(credential_hash=secret_hash(raw), family=family)
    RememberBrowserBinding.objects.create(browser_session_key=store.session_key, family=family)
    store["remember_family"] = str(family.pk)
    store.save()
    return raw, family.expires_at


@dataclass
class RestoreResult:
    state: str = "none"
    user: object = None
    store: object = None
    credential: str = ""
    expires_at: object = None


@transaction.atomic
def restore_browser(raw):
    if not isinstance(raw, str) or not SECRET_PATTERN.fullmatch(raw):
        return RestoreResult()
    credential = RememberBrowserCredential.objects.filter(pk=secret_hash(raw)).first()
    if credential is None:
        return RestoreResult()
    # Lock the family before the credential consistently with logout/renewal.
    family = RememberBrowserFamily.objects.select_for_update().filter(pk=credential.family_id).first()
    if family is None:
        return RestoreResult("invalid")
    credential = RememberBrowserCredential.objects.select_for_update().filter(pk=credential.pk).first()
    current_user = User.objects.filter(pk=family.user_id).first()
    if credential is None or current_user is None:
        return RestoreResult("invalid")
    if phone_verification_required(current_user):
        return RestoreResult("invalid")
    now = timezone.now()
    if not family_is_valid(family, current_user, now):
        _revoke_family(family, now)
        return RestoreResult("invalid")
    if credential.consumed_at is not None:
        if now - credential.consumed_at <= timedelta(seconds=RESTORE_RACE_SECONDS):
            # A parallel tab may have sent this cookie just before rotation.
            # Never authenticate it or emit Set-Cookie from its stale response.
            return RestoreResult("race")
        _revoke_family(family, now)
        return RestoreResult("invalid")
    store = create_browser_session(current_user, deadline=family.expires_at)
    if store is None:
        _revoke_family(family, now)
        return RestoreResult("invalid")
    old_keys = RememberBrowserBinding.objects.filter(family=family).values_list("browser_session_key", flat=True)
    Session.objects.filter(session_key__in=old_keys).delete()
    SSOAppSession.objects.filter(browser_session_key__in=old_keys, revoked_at__isnull=True).update(revoked_at=now)
    credential.consumed_at = now
    credential.save(update_fields=["consumed_at"])
    replacement = secrets.token_urlsafe(48)
    RememberBrowserCredential.objects.create(credential_hash=secret_hash(replacement), family=family)
    family.last_used_at = now
    family.save(update_fields=["last_used_at"])
    RememberBrowserBinding.objects.create(browser_session_key=store.session_key, family=family)
    store["remember_family"] = str(family.pk)
    store.save()
    return RestoreResult("restored", current_user, store, replacement, family.expires_at)


@transaction.atomic
def revoke_browser(browser_key="", remembered_credential=""):
    family_ids = set(RememberBrowserBinding.objects.filter(browser_session_key=browser_key).values_list("family_id", flat=True))
    if isinstance(remembered_credential, str) and SECRET_PATTERN.fullmatch(remembered_credential):
        family_ids.update(RememberBrowserCredential.objects.filter(pk=secret_hash(remembered_credential)).values_list("family_id", flat=True))
    for family in RememberBrowserFamily.objects.select_for_update().filter(pk__in=family_ids).order_by("pk"):
        _revoke_family(family)
    if browser_key:
        Session.objects.filter(session_key=browser_key).delete()
        SSOAppSession.objects.filter(browser_session_key=browser_key, revoked_at__isnull=True).update(revoked_at=timezone.now())


@transaction.atomic
def revoke_all_browsers(user):
    security = _locked_security_state(user)
    security.generation += 1
    security.save(update_fields=["generation"])
    now = timezone.now()
    for family in RememberBrowserFamily.objects.select_for_update().filter(user=user).order_by("pk"):
        _revoke_family(family, now)
    SSOAppSession.objects.filter(user=user, revoked_at__isnull=True).update(revoked_at=now)
