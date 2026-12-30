"""Smart Home user proof and current membership, owned by central SSO."""

from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlsplit
from uuid import UUID

import jwt
import requests
from django.conf import settings
from drf_yasg.utils import swagger_auto_schema
from rest_framework import serializers
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import APIException, AuthenticationFailed, PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import UserRateThrottle
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import AccessToken

from authentication.models import ServiceAccount
from authentication.verified_auth import require_verified_phone
from organization.models import OrganizationMember

SMART_HOME_CLIENT_ID = "arna-smart-home"
MEMBERSHIP_AUDIENCE = "arna-sso-smart-home"
MEMBERSHIP_SCOPE = "sso.smart_home.membership"


def encode_resource_token(token):
    # SimpleJWT's global audience must not replace this resource-specific audience.
    if settings.SIMPLE_JWT["ALGORITHM"] != "RS256":
        raise WorkspaceUnavailable()
    return jwt.encode(token.payload, settings.SIMPLE_JWT["SIGNING_KEY"], algorithm="RS256")


class WorkspaceUnavailable(APIException):
    status_code = 503
    default_detail = "Smart Home workspace verification is temporarily unavailable."
    default_code = "workspace_unavailable"


def workspace_ids(member):
    """Tenant context comes from the authoritative ArnaSite owner, never the browser."""
    issuer = settings.SIMPLE_JWT.get("ISSUER") or "https://sso.arnatech.id"
    delegated = AccessToken.for_user(member.user)
    delegated.set_exp(lifetime=timedelta(seconds=60))
    delegated["iss"], delegated["aud"] = issuer, "arna-site"
    delegated["sub"], delegated["org_id"] = str(member.user_id), str(member.organization_id)
    delegated["organization_id"] = str(member.organization_id)
    delegated["is_owner"] = member.organization.owner_id == member.user_id
    from iam.effective import effective_access
    delegated["roles"], delegated["permissions"] = effective_access(member.user, member.organization)
    url = getattr(settings, "SMART_HOME_ARNASITE_TENANTS_URL", "https://site.arnatech.id/tenants/")
    try:
        parsed = urlsplit(url)
        local = settings.DEBUG and parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}
        if not parsed.hostname or parsed.username or parsed.password or parsed.fragment or (parsed.scheme != "https" and not local):
            raise WorkspaceUnavailable()
        response = requests.get(url, headers={"Authorization": "Bearer " + encode_resource_token(delegated), "Accept": "application/json"},
                                timeout=2, allow_redirects=False)
        if response.status_code != 200:
            raise WorkspaceUnavailable()
        payload = response.json()
        rows = payload if isinstance(payload, list) else payload.get("results")
        if not isinstance(rows, list) or (isinstance(payload, dict) and payload.get("next")):
            raise WorkspaceUnavailable()
        tenants = set()
        for row in rows:
            if not isinstance(row, dict) or str(row.get("sso_organization_id")) != str(member.organization_id):
                raise WorkspaceUnavailable()
            if row.get("is_active") is True:
                tenants.add(str(UUID(str(row.get("tenant_id")))))
        return tenants
    except (requests.RequestException, ValueError, TypeError, AttributeError) as exc:
        raise WorkspaceUnavailable() from exc


def verified_workspace(user):
    require_verified_phone(user)
    member = OrganizationMember.objects.select_related("organization", "user").filter(user=user, is_session_active=True).first()
    if not user.is_active or member is None:
        raise PermissionDenied("Select an active organization before opening Smart Home.")
    tenants = workspace_ids(member)
    selected = str(member.active_tenant_id) if member.active_tenant_id else None
    if selected is None and len(tenants) == 1:
        selected = next(iter(tenants))
    if selected not in tenants:
        raise PermissionDenied("Select an authorized workspace before opening Smart Home.")
    fresh = OrganizationMember.objects.select_related("organization", "user").filter(
        pk=member.pk, organization_id=member.organization_id, user__is_active=True, is_session_active=True,
        active_tenant_id=member.active_tenant_id).first()
    if fresh is None:
        raise PermissionDenied("The active organization or workspace changed. Retry sign-in.")
    return fresh, UUID(selected)


def smart_home_proof(member, tenant_id, *, now, lifetime):
    if (settings.SIMPLE_JWT["ALGORITHM"] != "RS256"
            or settings.SIMPLE_JWT.get("USER_ID_CLAIM", "user_id") in {
                "sub", "organization_id", "tenant_id", "principal_type", "permissions", "aud", "iss", "jti", "exp", "iat", "token_type"}):
        raise WorkspaceUnavailable()
    user = member.user
    token = AccessToken.for_user(user)
    # A resource proof must not authenticate as a central SimpleJWT session.
    # Central JWTAuthentication resolves users by USER_ID_CLAIM, independently of aud.
    token.payload.pop(settings.SIMPLE_JWT.get("USER_ID_CLAIM", "user_id"), None)
    token.set_exp(from_time=now, lifetime=timedelta(seconds=lifetime))
    token["iss"] = settings.SIMPLE_JWT.get("ISSUER") or "https://sso.arnatech.id"
    token["aud"], token["sub"] = SMART_HOME_CLIENT_ID, str(user.pk)
    token["organization_id"], token["tenant_id"] = str(member.organization_id), str(tenant_id)
    token["principal_type"] = "user"
    from iam.effective import effective_access
    _, permissions = effective_access(user, member.organization)
    token["permissions"] = ["smart_home.home.create"] if (
        member.organization.owner_id == user.pk or "smart_home.home.create" in permissions
    ) else []
    # Product roles come from current HomeAccess; SSO grants only identity/workspace proof.
    return {"access": encode_resource_token(token), "token_type": "Bearer", "expires_in": lifetime}


@dataclass
class MembershipServicePrincipal:
    service: ServiceAccount
    is_authenticated: bool = True

    @property
    def pk(self):
        return self.service.pk


class MembershipThrottle(UserRateThrottle):
    scope = "smart_home_membership"

    def get_rate(self):
        return getattr(settings, "SMART_HOME_MEMBERSHIP_RATE", "600/min")


class MembershipServiceAuthentication(BaseAuthentication):
    def authenticate_header(self, request):
        return "Bearer"

    def authenticate(self, request):
        header = get_authorization_header(request).split()
        if not header:
            return None
        try:
            if len(header) != 2 or header[0].lower() != b"bearer" or settings.SIMPLE_JWT["ALGORITHM"] != "RS256":
                raise ValueError("Invalid authorization")
            claims = jwt.decode(header[1], settings.SIMPLE_JWT["VERIFYING_KEY"], algorithms=["RS256"],
                                issuer=settings.SIMPLE_JWT.get("ISSUER") or "https://sso.arnatech.id",
                                audience=MEMBERSHIP_AUDIENCE,
                                options={"require": ["exp", "iat", "iss", "aud", "jti", "token_type", "service_id", "client_id"]})
            service = ServiceAccount.objects.get(pk=UUID(claims["service_id"]), is_active=True)
            if (claims["token_type"] != "service" or claims.get("principal_type") != "service"
                    or claims["aud"] != MEMBERSHIP_AUDIENCE or claims.get("scopes") != [MEMBERSHIP_SCOPE]
                    or service.scopes != [MEMBERSHIP_SCOPE] or service.audiences != [MEMBERSHIP_AUDIENCE]
                    or claims["client_id"] != service.client_id or not 0 < claims["exp"] - claims["iat"] <= 300
                    or claims.get("org_id") != (str(service.organization_id) if service.organization_id else None)
                    or claims.get("tenant_id") != (str(service.tenant_id) if service.tenant_id else None)):
                raise ValueError("Membership service authorization changed")
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError, ServiceAccount.DoesNotExist) as exc:
            raise AuthenticationFailed("Invalid or revoked Smart Home membership service token.") from exc
        return MembershipServicePrincipal(service), claims


class MembershipRequest(serializers.Serializer):
    subject = serializers.UUIDField()
    organization_id = serializers.UUIDField()
    tenant_id = serializers.UUIDField()


class SmartHomeMembershipView(APIView):
    authentication_classes = [MembershipServiceAuthentication]
    permission_classes = [IsAuthenticated]
    throttle_classes = [MembershipThrottle]

    @swagger_auto_schema(request_body=MembershipRequest, operation_summary="Verify current Smart Home subject membership")
    def post(self, request):
        serializer = MembershipRequest(data=request.data)
        serializer.is_valid(raise_exception=True)
        values = serializer.validated_data
        service = request.user.service
        if ((service.organization_id and service.organization_id != values["organization_id"])
                or (service.tenant_id and service.tenant_id != values["tenant_id"])):
            raise PermissionDenied("Service scope does not permit this membership lookup.")
        member = OrganizationMember.objects.select_related("user", "organization").filter(
            user_id=values["subject"], user__is_active=True, organization_id=values["organization_id"],
        ).first()
        active = False
        if member:
            active = str(values["tenant_id"]) in workspace_ids(member)
            member = OrganizationMember.objects.select_related("organization", "user").filter(
                pk=member.pk, organization_id=values["organization_id"], user__is_active=True).first()
            active = bool(active and member)
        permissions = []
        if active:
            from iam.effective import effective_access
            _, granted = effective_access(member.user, member.organization)
            if member.organization.owner_id == member.user_id or "smart_home.home.create" in granted:
                permissions = ["smart_home.home.create"]
        return Response({"active": active, "permissions": permissions, **{key: str(value) for key, value in values.items()}},
                        headers={"Cache-Control": "no-store"})
