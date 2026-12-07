"""Audience-bound refresh families for the Smart Home server-side BFF."""

import base64
import hashlib
import re
import secrets
from datetime import timedelta

from django.contrib.sessions.models import Session as BrowserSession
from django.db import transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from rest_framework.exceptions import PermissionDenied
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle
from rest_framework.views import APIView

from .models import SSOAuthorizationCode, SmartHomeRefreshCredential, SmartHomeRefreshFamily
from .smart_home_proof import SMART_HOME_CLIENT_ID, smart_home_proof, verified_workspace

ABSOLUTE_LIFETIME = timedelta(days=7)
MAX_ACCESS_SECONDS = 300
RETRY_GRACE = timedelta(seconds=15)
OPAQUE_VALUE = re.compile(r"[A-Za-z0-9_-]{43}")


def fingerprint(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _new_credential(family, refresh, request_id):
    SmartHomeRefreshCredential.objects.create(
        credential_hash=fingerprint(refresh), request_id_hash=fingerprint(request_id), family=family,
    )


def _opaque_hmac(label, value):
    digest = salted_hmac(label, value, algorithm="sha256").digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _successor(family, refresh, request_id, label):
    # Reconstruct the same short-grace response without persisting either successor secret.
    return _opaque_hmac(f"arna-sso.smart-home.refresh.v1.{label}", f"{family.pk}:{refresh}:{request_id}")


def session_context(family):
    return _opaque_hmac("arna-sso.smart-home.session-context.v1",
                        f"{family.user_id}:{family.organization_id}:{family.tenant_id}")


def _pair(family, member, refresh, request_id, now):
    remaining = int((family.expires_at - now).total_seconds())
    if remaining <= 0:
        return _invalid()
    access = smart_home_proof(member, family.tenant_id, now=now, lifetime=min(MAX_ACCESS_SECONDS, remaining))
    return Response({**access, "refresh": refresh, "refresh_expires_in": remaining,
                     "refresh_request_id": request_id, "session_context": session_context(family)},
                    headers={"Cache-Control": "no-store"})


def _invalid():
    return Response({"error": "invalid_refresh"}, status=401, headers={"Cache-Control": "no-store"})


def _stale_retry():
    return Response({"error": "refresh_retry_stale"}, status=409, headers={"Cache-Control": "no-store"})


def _confirmed_browser_session(key, user):
    if not key:
        return True
    from .app_sessions import central_session
    return central_session(key, user) is not None


@transaction.atomic
def exchange_smart_home(auth_code):
    member, tenant_id = verified_workspace(auth_code.user)
    if not _confirmed_browser_session(auth_code.browser_session_key, member.user):
        return _invalid()
    now = timezone.now()
    expires_at = now + ABSOLUTE_LIFETIME
    if auth_code.browser_session_key:
        central_expiry = BrowserSession.objects.filter(session_key=auth_code.browser_session_key,
                                                       expire_date__gt=now).values_list("expire_date", flat=True).first()
        if central_expiry is None:
            return _invalid()
        expires_at = min(expires_at, central_expiry)
        if expires_at - now < timedelta(seconds=1):
            return _invalid()
    consumed = SSOAuthorizationCode.objects.filter(pk=auth_code.pk, used_at__isnull=True, expires_at__gt=now).update(used_at=now)
    if not consumed:
        return Response({"error": "Invalid or expired authorization code"}, status=400)
    family = SmartHomeRefreshFamily.objects.create(user_id=member.user_id, organization_id=member.organization_id,
                                                  member=member, tenant_id=tenant_id, redirect_uri=auth_code.redirect_uri,
                                                  browser_session_key=auth_code.browser_session_key,
                                                  expires_at=expires_at)
    refresh, request_id = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    _new_credential(family, refresh, request_id)
    expired = list(SmartHomeRefreshFamily.objects.select_for_update(skip_locked=True).filter(
        expires_at__lte=now).order_by("expires_at").values_list("pk", flat=True)[:5])
    if expired:
        SmartHomeRefreshFamily.objects.filter(pk__in=expired).delete()
    return _pair(family, member, refresh, request_id, now)


def _locked_credential(refresh):
    hashed = fingerprint(refresh)
    family_id = SmartHomeRefreshCredential.objects.filter(pk=hashed).values_list("family_id", flat=True).first()
    if family_id is None:
        return None, None
    family = SmartHomeRefreshFamily.objects.select_for_update().filter(pk=family_id).first()
    if family is None:
        return None, None
    credential = SmartHomeRefreshCredential.objects.filter(pk=hashed, family=family).first()
    return family, credential


def _revoke(family):
    if family.revoked_at is None:
        family.revoked_at = timezone.now()
        family.save(update_fields=["revoked_at"])


def _bound_member(family):
    from .sso_views import _is_redirect_allowed
    if not _is_redirect_allowed(SMART_HOME_CLIENT_ID, family.redirect_uri):
        return None
    try:
        member, tenant_id = verified_workspace(family.user)
    except PermissionDenied:
        return None
    if ((member.pk, member.user_id, member.organization_id, tenant_id)
            != (family.member_id, family.user_id, family.organization_id, family.tenant_id)
            or not _confirmed_browser_session(family.browser_session_key, member.user)):
        return None
    return member


@transaction.atomic
def refresh_smart_home(refresh, request_id):
    family, credential = _locked_credential(refresh)
    if credential is None or family.revoked_at is not None or family.expires_at <= timezone.now():
        return _invalid()
    if not constant_time_compare(credential.request_id_hash, fingerprint(request_id)):
        if credential.consumed_at is not None:
            # Return the denial without throwing so revocation commits under the family lock.
            _revoke(family)
        return _invalid()
    if credential.consumed_at and timezone.now() >= credential.consumed_at + RETRY_GRACE:
        return _stale_retry()

    next_refresh = _successor(family, refresh, request_id, "credential")
    next_request = _successor(family, refresh, request_id, "request-id")
    if credential.consumed_at and not SmartHomeRefreshCredential.objects.filter(
            pk=fingerprint(next_refresh), family=family, consumed_at__isnull=True).exists():
        return _stale_retry()

    member = _bound_member(family)
    if member is None:
        _revoke(family)
        return _invalid()
    now = timezone.now()
    if credential.consumed_at and now >= credential.consumed_at + RETRY_GRACE:
        return _stale_retry()
    response = _pair(family, member, next_refresh, next_request, now)
    if response.status_code != 200 or credential.consumed_at:
        return response

    credential.consumed_at = now
    credential.save(update_fields=["consumed_at"])
    _new_credential(family, next_refresh, next_request)
    return response


@transaction.atomic
def revoke_smart_home(refresh):
    family, credential = _locked_credential(refresh)
    if credential is not None:
        _revoke(family)


class SmartHomeRefreshThrottle(AnonRateThrottle):
    scope = "smart_home_resource_refresh"
    rate = "600/min"


def _value(data, field):
    value = data.get(field)
    return value if isinstance(value, str) and OPAQUE_VALUE.fullmatch(value) else None


@method_decorator(never_cache, name="dispatch")
class SmartHomeResourceView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    parser_classes = [JSONParser]
    throttle_classes = [SmartHomeRefreshThrottle]

    def post(self, request):
        data = request.data
        if not isinstance(data, dict) or data.get("client_id") != SMART_HOME_CLIENT_ID:
            return _invalid()
        refresh = _value(data, "refresh")
        if not refresh:
            return _invalid()
        return self.exchange(refresh, data)


class SmartHomeRefreshView(SmartHomeResourceView):
    def exchange(self, refresh, data):
        request_id = _value(data, "request_id")
        return refresh_smart_home(refresh, request_id) if request_id else _invalid()


class SmartHomeRevokeView(SmartHomeResourceView):
    def exchange(self, refresh, data):
        revoke_smart_home(refresh)
        return Response({"revoked": True})
