import base64
import hashlib
from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.http import HttpResponseRedirect
from django.middleware.csrf import rotate_token
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_GET
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from rest_framework import serializers, status
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.authentication import JWTAuthentication
from drf_yasg import openapi
from drf_yasg.utils import swagger_auto_schema

from authentication.models import SSOAllowedRedirectURI, SSOAuthorizationCode, User
from authentication.serializers import MyTokenObtainPairSerializer
from authentication.website_proof import WEBSITE_CLIENT_ID, website_customer_proof
from authentication.crm_proof import CRM_CLIENT_ID, crm_dashboard_proof
from authentication.smart_home_proof import SMART_HOME_CLIENT_ID
from authentication.smart_home_refresh import exchange_smart_home
from authentication.redirect_policy import ACCOUNTING_APP_CLIENT_ID, is_http_loopback_redirect
from authentication.remember_me import (
    REMEMBER_COOKIE, browser_session_valid, clear_browser_cookies, consume_interactive_proof,
    create_browser_session, issue_remember, restore_browser, revoke_all_browsers, revoke_browser,
    set_browser_cookie, set_remember_cookie,
)
from django.db import transaction

PKCE_ALLOWED_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


class SSOAuthorizeSerializer(serializers.Serializer):
    client_id = serializers.CharField(max_length=120)
    redirect_uri = serializers.URLField(max_length=500)
    code_challenge = serializers.CharField(min_length=43, max_length=128)
    code_challenge_method = serializers.ChoiceField(
        choices=("S256", "plain"),
        default="S256",
    )
    state = serializers.CharField(required=False, allow_blank=True, max_length=500)

    def validate_code_challenge(self, value):
        if not set(value).issubset(PKCE_ALLOWED_CHARS):
            raise serializers.ValidationError("Invalid PKCE code_challenge")
        return value


class SSOTokenExchangeSerializer(serializers.Serializer):
    grant_type = serializers.ChoiceField(choices=("authorization_code",))
    client_id = serializers.CharField(max_length=120)
    redirect_uri = serializers.URLField(max_length=500)
    code = serializers.CharField()
    code_verifier = serializers.CharField(min_length=43, max_length=128)

    def validate_code_verifier(self, value):
        if not set(value).issubset(PKCE_ALLOWED_CHARS):
            raise serializers.ValidationError("Invalid PKCE code_verifier")
        return value


def _is_redirect_allowed(client_id, redirect_uri):
    if client_id == ACCOUNTING_APP_CLIENT_ID:
        return urlsplit(redirect_uri).scheme == "https" and SSOAllowedRedirectURI.objects.filter(
            client_id=client_id, redirect_uri=redirect_uri, is_active=True,
        ).exists()
    if urlsplit(redirect_uri).scheme == "http":
        # Never let the legacy global URL fallback authorize another client or
        # another port/path on a developer's machine, including when DEBUG is on.
        return is_http_loopback_redirect(redirect_uri) and SSOAllowedRedirectURI.objects.filter(
            client_id=client_id, redirect_uri=redirect_uri, is_active=True,
        ).exists()
    if client_id in {CRM_CLIENT_ID, SMART_HOME_CLIENT_ID}:
        parsed = urlsplit(redirect_uri)
        local = settings.DEBUG and parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}
        return SSOAllowedRedirectURI.objects.filter(client_id=client_id, redirect_uri=redirect_uri, is_active=True).exists() or (
            local and redirect_uri in set(getattr(settings, "SSO_ALLOWED_REDIRECT_URIS", []))
        )
    return SSOAllowedRedirectURI.objects.filter(
        client_id=client_id,
        redirect_uri=redirect_uri,
        is_active=True,
    ).exists() or redirect_uri in set(getattr(settings, "SSO_ALLOWED_REDIRECT_URIS", []))


def _challenge_from_verifier(verifier, method):
    if method == "plain":
        return verifier
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


SSO_BROWSER_COOKIE = "__Host-arna_sso"
SSO_BROWSER_SECONDS = 8 * 3600
ACCOUNT_HOME = "https://account.arnatech.id/"
PKCE_FIELDS = ("client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method")


def _browser_params(values):
    if not any(key in values for key in PKCE_FIELDS):
        return None
    if any(not isinstance(values.get(key), str) or not values[key] for key in PKCE_FIELDS):
        raise serializers.ValidationError("Tautan masuk aplikasi tidak lengkap. Mulai kembali dari aplikasi.")
    serializer = SSOAuthorizeSerializer(data=values)
    if not serializer.is_valid():
        raise serializers.ValidationError("Tautan masuk aplikasi tidak valid. Mulai kembali dari aplikasi.")
    data = serializer.validated_data
    if data["code_challenge_method"] != "S256":
        raise serializers.ValidationError("Masuk melalui browser memerlukan S256 PKCE.")
    callback = urlsplit(data["redirect_uri"])
    local = is_http_loopback_redirect(data["redirect_uri"])
    if (callback.scheme != "https" and not local) or callback.username or callback.password or callback.fragment:
        raise serializers.ValidationError("Alamat kembali aplikasi tidak valid.")
    if not _is_redirect_allowed(data["client_id"], data["redirect_uri"]):
        raise serializers.ValidationError("Alamat kembali aplikasi belum terdaftar di Arna SSO.")
    return data


def _browser_store(request):
    key = request.COOKIES.get(SSO_BROWSER_COOKIE, "")
    if len(key) == 32 and key.isascii() and key.isalnum():
        return SessionStore(session_key=key)
    return SessionStore()


def _browser_fingerprint(user):
    return salted_hmac("arna.sso.browser.v1", user.get_session_auth_hash() + (user.mfa_secret or "")).hexdigest()


def _browser_user(request):
    store = _browser_store(request)
    if not store.session_key:
        return None
    user_id = store.get("browser_user")
    if not user_id:
        return None
    user = User.objects.filter(pk=user_id, is_active=True).first()
    if user and browser_session_valid(store, user):
        return user
    return None


def _browser_entry(request, *, registering=False):
    template = "sso_register.html" if registering else "sso_login.html"
    params = error = None
    manage_identity = show_session = whatsapp = False
    try:
        options = (*PKCE_FIELDS, "manage", "session", "method")
        if any(len(request.GET.getlist(key)) > 1 for key in options):
            raise serializers.ValidationError("Tautan masuk aplikasi tidak valid.")
        params = _browser_params(request.GET)
        if "manage" in request.GET:
            if registering or params or request.GET["manage"] != "identity" or "session" in request.GET:
                raise serializers.ValidationError("Tautan pengaturan akun tidak valid.")
            manage_identity = True
        show_session = not registering and not params and request.GET.get("session") == "1"
        whatsapp = not manage_identity and request.GET.get("method") == "whatsapp"
    except serializers.ValidationError as exc:
        params, error = None, str(exc.detail[0])

    user = _browser_user(request) if not error and not manage_identity else None
    restored = None
    if not error and not manage_identity and user is None:
        restored = restore_browser(request.COOKIES.get(REMEMBER_COOKIE, ""))
        if restored.state == "race":
            return render(request, template, {
                "login_error": "Sesi sedang dipulihkan di tab lain. Muat ulang halaman ini.",
            }, status=409)
        if restored.state == "restored":
            user = restored.user
            rotate_token(request)

    response = None
    if user and params:
        browser_key = restored.store.session_key if restored and restored.state == "restored" else request.COOKIES[SSO_BROWSER_COOKIE]
        result = _issue_authorization_code(user, params, browser_session_key=browser_key)
        if result.status_code == 201:
            response = HttpResponseRedirect(result.data["redirect_url"])
        else:
            error = result.data["error"]
    elif user and not show_session:
        response = HttpResponseRedirect(ACCOUNT_HOME)

    if response is None:
        query = "?" + urlencode(params) if params else ""
        login_url = reverse("sso_login_page") + query
        response = render(request, template, {
            "browser_user": user,
            "login_error": error,
            "account_home": ACCOUNT_HOME,
            "login_url": login_url,
            "register_url": reverse("sso_register_page") + query,
            "whatsapp_url": login_url + ("&" if params else "?") + "method=whatsapp",
            "login_config": {
                "pkce": params,
                "googleClientId": settings.SSO_GOOGLE_CLIENT_ID,
                "reverseWhatsApp": settings.SSO_REVERSE_WHATSAPP_NUMBER,
                "manageIdentity": manage_identity,
                "whatsapp": whatsapp,
            },
            "registration_destination": login_url if params else ACCOUNT_HOME,
        }, status=400 if error else 200)
        response["Cross-Origin-Opener-Policy"] = "same-origin-allow-popups"
        response["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if restored and restored.state == "restored":
        set_browser_cookie(response, restored.store)
        set_remember_cookie(response, restored.credential, restored.expires_at)
    return response


@require_GET
@never_cache
def sso_login_page(request):
    return _browser_entry(request)


@require_GET
@never_cache
def sso_register_page(request):
    return _browser_entry(request, registering=True)


@method_decorator(csrf_protect, name="dispatch")
@method_decorator(never_cache, name="dispatch")
class SSOBrowserSessionView(APIView):
    """Turn a fully authenticated human login into a host-only browser session."""
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def post(self, request):
        token = request.auth
        if (token.get("token_type") != "access" or token.get("type") == "pre_auth"
                or token.get("principal_type", "user") != "user"
                or token.get("aud") != settings.SIMPLE_JWT.get("AUDIENCE")
                or token.get("device_id") or token.get("tenant_ids")):
            raise PermissionDenied("A human SSO login is required.")
        if not isinstance(request.data, dict):
            raise serializers.ValidationError("Expected a JSON object.")
        remembered = request.data.get("remember_me", False)
        if type(remembered) is not bool:
            raise serializers.ValidationError({"remember_me": "Expected true or false."})
        params = _browser_params(request.data)
        manage_identity = request.data.get("manage_identity", False)
        if type(manage_identity) is not bool or (manage_identity and params):
            raise serializers.ValidationError({"manage_identity": "Expected a separate identity management sign-in."})
        with transaction.atomic():
            generation = consume_interactive_proof(request.user, token)
            store = create_browser_session(request.user, generation=generation)
            destination = ACCOUNT_HOME
            if manage_identity:
                store["identity_management_at"] = token["browser_auth_at"]
                store.save()
                destination = reverse("account_security_page")
            elif params:
                result = _issue_authorization_code(request.user, params, browser_session_key=store.session_key)
                if result.status_code != 201:
                    transaction.set_rollback(True)
                    return result
                destination = result.data["redirect_url"]
            revoke_browser(request.COOKIES.get(SSO_BROWSER_COOKIE, ""), request.COOKIES.get(REMEMBER_COOKIE, ""))
            remembered_credential = issue_remember(request.user, store) if remembered else None
        rotate_token(request)
        response = Response({"redirect_url": destination})
        set_browser_cookie(response, store)
        if remembered_credential:
            set_remember_cookie(response, *remembered_credential)
        else:
            response.delete_cookie(REMEMBER_COOKIE, path="/", samesite="Lax")
        return response


@method_decorator(csrf_protect, name="dispatch")
@method_decorator(never_cache, name="dispatch")
class SSOBrowserLogoutView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        if not isinstance(request.data, dict):
            raise serializers.ValidationError("Expected a JSON object.")
        all_devices = request.data.get("all", False)
        if not (type(all_devices) is bool or (type(all_devices) is str and all_devices in ("true", "false"))):
            raise serializers.ValidationError({"all": "Expected true or false."})
        if all_devices is True or all_devices == "true":
            user = _browser_user(request)
            if user is None:
                raise PermissionDenied("Masuk kembali sebelum keluar dari semua perangkat.")
            revoke_all_browsers(user)
        revoke_browser(request.COOKIES.get(SSO_BROWSER_COOKIE, ""), request.COOKIES.get(REMEMBER_COOKIE, ""))
        rotate_token(request)
        response = HttpResponseRedirect("/login/")
        clear_browser_cookies(response)
        return response


class SSOAuthorizeCodeView(APIView):
    """
    Create a short-lived one-time code after the user has authenticated on SSO.

    External products should redirect users to the SSO UI. After passkey/password/MFA
    login succeeds on sso.arnatech.id, that UI calls this endpoint with its JWT and
    redirects the browser to the returned redirect_url.
    """

    permission_classes = [IsAuthenticated]
    authentication_classes = [JWTAuthentication]

    @swagger_auto_schema(
        operation_summary="Browser SSO - create authorization code",
        operation_description="""Create a short-lived, one-time authorization code protected by PKCE.

**Use it for:** signing a browser user into a registered Arna product without giving the product the user's SSO password.

**Steps:**
1. Product client creates a cryptographically random PKCE `code_verifier` and S256 `code_challenge`.
2. After user login at SSO, call this endpoint with the user's bearer token, registered `client_id`, exact registered `redirect_uri`, challenge, and optional `state`.
3. Redirect the browser to returned `redirect_url`.
4. Product backend receives `code` and exchanges it once at `/auth/sso/token/` using the original `code_verifier`.

Never exchange codes in browser JavaScript. Validate `state` in the product callback to prevent CSRF.
""",
        request_body=SSOAuthorizeSerializer,
        responses={201: openapi.Response(description="One-time authorization code and callback URL", examples={"application/json": {"code": "opaque-one-time-code", "redirect_url": "https://product.example/callback?code=opaque-one-time-code&state=request-state", "expires_in": 120}}), 400: "Redirect URI is not registered or payload is invalid", 401: "User bearer token required", 403: "User account is not active"},
    )
    def post(self, request):
        serializer = SSOAuthorizeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        return _issue_authorization_code(request.user, data)


def _issue_authorization_code(user, data, browser_session_key=""):
    if not user.is_active:
        return Response(
            {"error": "Account is not active. Please verify your email/phone first."},
            status=status.HTTP_403_FORBIDDEN,
        )

    redirect_uri = data["redirect_uri"]
    if is_http_loopback_redirect(redirect_uri) and data["code_challenge_method"] != "S256":
        return Response({"error": "HTTP loopback callbacks require S256 PKCE"}, status=400)
    if data["client_id"] in {CRM_CLIENT_ID, SMART_HOME_CLIENT_ID} and data["code_challenge_method"] != "S256":
        return Response({"error": "This application requires S256 PKCE"}, status=400)
    if data["client_id"] == WEBSITE_CLIENT_ID:
        if data["code_challenge_method"] != "S256":
            return Response({"error": "Website verification requires S256 PKCE"}, status=400)
        if not user.phone_verified or not user.phone_number:
            return Response({"error": "Verified phone identity is required"}, status=403)
    if not _is_redirect_allowed(data["client_id"], redirect_uri):
        return Response(
            {"error": "redirect_uri is not allowed"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    expires_at = timezone.now() + timezone.timedelta(
        seconds=settings.SSO_AUTH_CODE_LIFETIME_SECONDS
    )
    code, _ = SSOAuthorizationCode.create_for_user(
        user=user,
        client_id=data["client_id"],
        redirect_uri=redirect_uri,
        code_challenge=data["code_challenge"],
        code_challenge_method=data["code_challenge_method"],
        expires_at=expires_at,
        browser_session_key=browser_session_key,
    )

    query = {"code": code}
    if data.get("state"):
        query["state"] = data["state"]

    separator = "&" if "?" in redirect_uri else "?"
    redirect_url = f"{redirect_uri}{separator}{urlencode(query)}"
    return Response(
        {
            "code": code,
            "redirect_url": redirect_url,
            "expires_in": settings.SSO_AUTH_CODE_LIFETIME_SECONDS,
        },
        status=status.HTTP_201_CREATED,
    )

class SSOTokenExchangeView(APIView):
    """
    Exchange a one-time SSO code for the normal Arna SSO JWT token pair.

    This endpoint is intended for the product backend callback handler, not for
    direct passkey login on unrelated product domains.
    """

    permission_classes = [AllowAny]
    authentication_classes = []

    @swagger_auto_schema(
        operation_summary="Browser SSO - exchange authorization code",
        operation_description="""Exchange a valid, unexpired SSO authorization code for the normal Arna JWT pair.

**Use it for:** the trusted backend endpoint behind a product's registered redirect URI.

**Steps:**
1. Receive `code` and `state` on the product callback.
2. Validate the callback `state` against the original browser session.
3. Send `code`, the original PKCE `code_verifier`, identical `client_id`, and identical registered `redirect_uri` to this endpoint from the product backend.
4. Store the returned refresh token only in a secure server-side or secure client session according to your product design.

The code is single-use; an invalid verifier, reused code, or changed redirect URI is rejected.
""",
        request_body=SSOTokenExchangeSerializer,
        responses={200: openapi.Response(description="User JWT token pair", examples={"application/json": {"access": "eyJ...", "refresh": "eyJ...", "token_type": "Bearer", "expires_in": 300}}), 400: "Invalid/expired/reused code, redirect URI, or PKCE verifier", 403: "User account is not active"},
    )
    def post(self, request):
        serializer = SSOTokenExchangeSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        if not _is_redirect_allowed(data["client_id"], data["redirect_uri"]):
            return Response(
                {"error": "redirect_uri is not allowed"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        code_hash = SSOAuthorizationCode.hash_code(data["code"])
        auth_code = (
            SSOAuthorizationCode.objects.select_related("user")
            .filter(
                code_hash=code_hash,
                client_id=data["client_id"],
                redirect_uri=data["redirect_uri"],
            )
            .first()
        )

        if not auth_code or auth_code.is_used() or auth_code.is_expired():
            return Response(
                {"error": "Invalid or expired authorization code"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        expected_challenge = _challenge_from_verifier(
            data["code_verifier"],
            auth_code.code_challenge_method,
        )
        if not constant_time_compare(expected_challenge, auth_code.code_challenge):
            return Response(
                {"error": "Invalid code_verifier"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user = auth_code.user
        if not user.is_active:
            return Response(
                {"error": "Account is not active. Please verify your email/phone first."},
                status=status.HTTP_403_FORBIDDEN,
            )

        if data["client_id"] == WEBSITE_CLIENT_ID:
            if auth_code.code_challenge_method != "S256":
                return Response({"error": "Website verification requires S256 PKCE"}, status=400)
            try:
                proof = website_customer_proof(user)
            except ValueError:
                return Response({"error": "Verified phone identity is required"}, status=403)
            # Consume the website code once even if two exchanges race.
            consumed = SSOAuthorizationCode.objects.filter(
                pk=auth_code.pk, used_at__isnull=True, expires_at__gt=timezone.now()
            ).update(used_at=timezone.now())
            if not consumed:
                return Response({"error": "Invalid or expired authorization code"}, status=400)
            return Response(proof, status=status.HTTP_200_OK)

        if data["client_id"] == SMART_HOME_CLIENT_ID:
            if auth_code.code_challenge_method != "S256":
                return Response({"error": "Smart Home requires S256 PKCE"}, status=400)
            return exchange_smart_home(auth_code)

        if data["client_id"] == CRM_CLIENT_ID:
            if auth_code.code_challenge_method != "S256":
                return Response({"error": "CRM requires S256 PKCE"}, status=400)
            proof = crm_dashboard_proof(user)
            consumed = SSOAuthorizationCode.objects.filter(
                pk=auth_code.pk, used_at__isnull=True, expires_at__gt=timezone.now()
            ).update(used_at=timezone.now())
            if not consumed:
                return Response({"error": "Invalid or expired authorization code"}, status=400)
            return Response(proof, status=status.HTTP_200_OK)

        consumed = SSOAuthorizationCode.objects.filter(
            pk=auth_code.pk, used_at__isnull=True, expires_at__gt=timezone.now()
        ).update(used_at=timezone.now())
        if not consumed:
            return Response({"error": "Invalid or expired authorization code"}, status=400)
        refresh = MyTokenObtainPairSerializer.get_token(user)
        return Response(
            {
                "refresh": str(refresh),
                "access": str(refresh.access_token),
                "token_type": "Bearer",
                "expires_in": int(settings.SIMPLE_JWT["ACCESS_TOKEN_LIFETIME"].total_seconds()),
            },
            status=status.HTTP_200_OK,
        )
