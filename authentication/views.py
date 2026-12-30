from authentication.browser_auth import interactive_login_payload
import pyotp
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.tokens import AccessToken
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from rest_framework_simplejwt.tokens import UntypedToken
from django.contrib.auth import authenticate
from django.contrib.auth.hashers import make_password
from google.auth.exceptions import GoogleAuthError, TransportError
from django.utils.timezone import now
from authentication.models import ServiceAccount, User
from authentication.serializers import UserSerializer, MyTokenObtainPairSerializer, PreAuthTokenSerializer, MyTokenRefreshSerializer
from datetime import timedelta
from .signals import send_otp_email
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.utils.encoding import force_bytes, force_str
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.core.mail import send_mail
from django.conf import settings
from authentication.serializers import PasswordResetRequestSerializer, PasswordResetConfirmSerializer, ChangePasswordSerializer
from user_profile.models import UserProfile
from .mfa import begin_enrollment, verify_factor, limit_invalid_challenge
from .otp_purpose import EMAIL_ACTIVATION, PASSWORD_RESET, clear_otp, matches_otp
from rest_framework.exceptions import Throttled
from rest_framework_simplejwt.exceptions import TokenError
from django.core.exceptions import ValidationError
from django.db import transaction
from .service_throttles import (
    ServiceTokenIPThrottle, ServiceTokenFailureThrottle, AuthenticatedServiceTokenThrottle,
)

from drf_yasg.utils import swagger_auto_schema
from drf_yasg import openapi
from authentication.signals import (
    user_registered,
    user_logged_in,
    user_logged_out,
    mfa_setup,
    user_token_refreshed,
    mfa_login_attempt,
    mfa_verified,
)
from google.oauth2 import id_token
from google.auth.transport import requests


class ServiceTokenView(APIView):
    """Issue an audience-bound service access token for a configured service account.

    Use this endpoint for server-to-server calls. It is not a user login flow:
    the resulting token represents the service account, carries its configured
    scopes and optional organization, and must never be exposed to browsers.
    """
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_classes = [ServiceTokenIPThrottle]

    @swagger_auto_schema(
        operation_summary="Service account token",
        operation_description="""Exchange configured service-account credentials for a short-lived access token.

**Use it for:** backend jobs, trusted microservices, and CI agents. Do not use it for an interactive user.

**Steps:**
1. Create/activate a Service Account in Django Admin with its permitted audiences and scopes.
2. Keep `client_secret` in a server-side secret manager.
3. POST the credentials and one configured `audience`.
4. Send the returned value as `Authorization: Bearer <access>` to that audience.
5. Request a new token after expiry; this endpoint does not return a refresh token.
""",
        request_body=openapi.Schema(type=openapi.TYPE_OBJECT, required=["client_id", "client_secret", "audience"], properties={
            "client_id": openapi.Schema(type=openapi.TYPE_STRING, example="arna-social-ai-backend"),
            "client_secret": openapi.Schema(type=openapi.TYPE_STRING, format="password"),
            "audience": openapi.Schema(type=openapi.TYPE_STRING, example="arna_social_ai"),
        }),
        responses={200: openapi.Response(description="Service access token", examples={"application/json": {"access": "eyJ...", "token_type": "Bearer", "expires_in": 300}}), 400: "Audience is missing or not configured for this service", 401: "Invalid client credentials"},
    )
    def post(self, request):
        failures = ServiceTokenFailureThrottle()
        if not failures.allow_request(request, self):
            self.throttled(request, failures.wait())
        client_id = str(request.data.get("client_id", "")).strip()
        client_secret = str(request.data.get("client_secret", ""))
        service = ServiceAccount.objects.filter(client_id=client_id, is_active=True).first()
        if not service or not service.check_client_secret(client_secret):
            failures.record_failure()
            return Response({"error": "Invalid client credentials."}, status=status.HTTP_401_UNAUTHORIZED)

        self.authenticated_service = service
        client_budget = AuthenticatedServiceTokenThrottle()
        if not client_budget.allow_request(request, self):
            self.throttled(request, client_budget.wait())

        token = AccessToken()
        token.set_exp(lifetime=timedelta(minutes=settings.SERVICE_ACCESS_TOKEN_LIFETIME_MINUTES))
        token["principal_type"] = "service"
        token["iss"] = settings.SIMPLE_JWT.get("ISSUER") or "https://sso.arnatech.id"
        token["service_id"] = str(service.id)
        token["client_id"] = service.client_id
        token["org_id"] = str(service.organization_id) if service.organization_id else None
        audience = str(request.data.get("audience", "")).strip()
        if not audience or audience not in service.audiences:
            return Response({"error": "A configured audience is required."}, status=status.HTTP_400_BAD_REQUEST)
        token["scopes"] = service.scopes
        token["aud"] = audience
        archive_scopes = {"storage.eoffice_archive.read", "storage.eoffice_archive.write", "storage.eoffice_archive.cleanup"}
        archive_account = bool(archive_scopes.intersection(service.scopes))
        if archive_account:
            if (
                set(service.scopes) - archive_scopes
                or service.audiences != ["storage"]
                or not service.organization_id
                or not service.tenant_id
            ):
                return Response({"error": "E-Office archive requires a dedicated workspace-bound storage account."}, status=400)
            token["token_type"] = "service"
            token["tenant_id"] = str(service.tenant_id)
            token.set_exp(lifetime=timedelta(minutes=5))
        if "sso.device.introspect" in service.scopes:
            if service.scopes != ["sso.device.introspect"] or service.audiences != ["arna-sso-devices"]:
                return Response({"error": "Device introspection requires a dedicated service account with only its scope and audience."}, status=status.HTTP_400_BAD_REQUEST)
            token["token_type"] = "service"
            token["tenant_id"] = str(service.tenant_id) if service.tenant_id else None
            token.set_exp(lifetime=timedelta(minutes=5))
        if "sso.whatsapp.register" in service.scopes:
            if service.scopes != ["sso.whatsapp.register"] or service.audiences != ["arna-sso-registration"] or audience != "arna-sso-registration":
                return Response({"error": "Registration service must have only its registration scope and audience."}, status=status.HTTP_400_BAD_REQUEST)
            token["token_type"] = "service"
            token["scope"] = "sso.whatsapp.register"
            token.set_exp(lifetime=timedelta(minutes=5))
        if "crm.website_chat" in service.scopes:
            # Website credentials have one registered tenant and no dashboard grants.
            # Request-supplied organization/tenant/scope fields are never authority.
            if (
                service.scopes != ["crm.website_chat"]
                or service.audiences != ["arna-crm"]
                or audience != "arna-crm"
                or not service.organization_id
                or not service.tenant_id
            ):
                return Response({"error": "Website service registration is incomplete."}, status=status.HTTP_400_BAD_REQUEST)
            token["token_type"] = "service"
            token["scope"] = "crm.website_chat"
            token["tenant_id"] = str(service.tenant_id)
        if "sso.smart_home.membership" in service.scopes:
            if service.scopes != ["sso.smart_home.membership"] or service.audiences != ["arna-sso-smart-home"]:
                return Response({"error": "Smart Home membership requires a dedicated service account."}, status=400)
            token["token_type"] = "service"
            token["tenant_id"] = str(service.tenant_id) if service.tenant_id else None
            token.set_exp(lifetime=timedelta(minutes=5))
        expires_in = 300 if archive_account or service.scopes in (["sso.whatsapp.register"], ["sso.device.introspect"], ["sso.smart_home.membership"]) else settings.SERVICE_ACCESS_TOKEN_LIFETIME_MINUTES * 60
        encoded = str(token)
        if service.scopes == ["sso.smart_home.membership"]:
            from .smart_home_proof import encode_resource_token
            encoded = encode_resource_token(token)
        return Response({"access": encoded, "token_type": "Bearer", "expires_in": expires_in})

class RegisterView(APIView):
    permission_classes = [AllowAny]  # Allow unauthenticated users to register

    @swagger_auto_schema(
        request_body=UserSerializer,
        operation_description="Register a new user.",
        responses={
            201: openapi.Response(
                description="User registered successfully",
                examples={
                    "application/json": {
                        "refresh": "eyJhbGciOiJIUzI1...",
                        "access": "eyJhbGciOiJIUzI1...",
                    }
                },
            ),
            400: "Bad Request",
        },
    )
    def post(self, request):
        serializer = UserSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            # Emit signal to log the registration asynchronously
            user_registered.send(
                sender=self.__class__, user=user, metadata={"email": user.email}
            )
            if settings.SSO_REQUIRE_VERIFIED_PHONE:
                return Response(
                    {"email_verification_required": True, "phone_verification_required": True,
                     "detail": "Verify your email, then sign in to verify your WhatsApp number."},
                    status=status.HTTP_201_CREATED,
                )
            refresh = MyTokenObtainPairSerializer.get_token(user)
            return Response(
                {
                    "refresh": str(refresh),
                    "access": str(refresh.access_token),
                },
                status=status.HTTP_201_CREATED,
            )
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class LoginView(TokenObtainPairView):
    """
    This will handle login and return access and refresh tokens if MFA is not enabled.
    """
    serializer_class = MyTokenObtainPairSerializer

    @swagger_auto_schema(
        operation_description="Login a user and return access and refresh tokens.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "email": openapi.Schema(
                    type=openapi.TYPE_STRING, description="User email"
                ),
                "password": openapi.Schema(
                    type=openapi.TYPE_STRING, description="User password"
                ),
            },
            required=["email", "password"],
        ),
        responses={
            200: openapi.Response(
                description="JWT tokens returned",
                examples={
                    "application/json": {
                        "refresh": "eyJhbGciOiJIUzI1...",
                        "access": "eyJhbGciOiJIUzI1...",
                    }
                },
            ),
            400: "Invalid credentials",
        },
    )
    def post(self, request):
        response = super().post(request)

        if response.status_code == 200:
            user = User.objects.filter(email__iexact=request.data.get("email", "")).first()
            if user:
                # Emit signal to log login asynchronously
                user_logged_in.send(
                    sender=self.__class__, user=user, metadata={"email": user.email}
                )

        return response


class LogoutView(APIView):
    # A previously issued credential can still be used to end its own session.
    authentication_classes = [JWTAuthentication]

    @swagger_auto_schema(
        operation_description="Logout user by blacklisting the refresh token.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "refresh": openapi.Schema(
                    type=openapi.TYPE_STRING, description="Refresh token"
                )
            },
            required=["refresh"],
        ),
        responses={205: "Logout successful", 400: "Bad Request"},
    )
    def post(self, request):
        try:
            refresh_token = request.data["refresh"]
            token = RefreshToken(refresh_token)
            token.blacklist()

            user = request.user
            # Emit signal to log logout asynchronously
            user_logged_out.send(
                sender=self.__class__,
                user=user,
                metadata={"refresh_token": refresh_token},
            )

            return Response(status=status.HTTP_205_RESET_CONTENT)
        except Exception:
            return Response(status=status.HTTP_400_BAD_REQUEST)


class RefreshTokenView(TokenRefreshView):
    """
    This view will handle refreshing access tokens.
    """
    serializer_class = MyTokenRefreshSerializer

    """
    This view will handle refreshing access tokens.
    """

    @swagger_auto_schema(
        operation_description="Refresh JWT access token using a refresh token.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "refresh": openapi.Schema(
                    type=openapi.TYPE_STRING, description="The refresh token to use"
                ),
            },
            required=["refresh"],
        ),
        responses={
            200: openapi.Response(
                description="New access token",
                examples={
                    "application/json": {
                        "access": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
                    }
                },
            ),
            400: "Invalid token or token expired",
        },
    )
    def post(self, request, *args, **kwargs):
        response = super().post(request, *args, **kwargs)

        if response.status_code == 200:
            # Emit signal for token refresh action
            user = request.user
            user_token_refreshed.send(
                sender=self.__class__,
                user=user,
                metadata={"refresh_token": request.data.get("refresh")},
            )

        return response


class SetMFAView(APIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="Start a pending MFA enrollment. Confirm the authenticator code at mfa/confirm/ before MFA becomes active.",
        responses={
            200: openapi.Response(
                description="MFA secret and QR code URL returned",
                examples={
                    "application/json": {
                        "mfa_secret": "SECRET_CODE",
                        "qr_code_url": "otpauth://totp/Arna%20SSO:testuser@example.com?secret=SECRET_CODE&issuer=Arna%20SSO",
                    }
                },
            ),
            400: openapi.Response(
                description="MFA is already enabled"
            ),
            401: "Unauthorized",
        },
    )
    def post(self, request):
        user = request.user
        if user.mfa_secret:
            return Response(
                {"error": "MFA is already enabled. Disable it first before setting a new secret."},
                status=status.HTTP_400_BAD_REQUEST
            )

        secret = begin_enrollment(user.pk)
        if secret is None:
            return Response({"error": "MFA is already enabled."}, status=400)
        totp = pyotp.TOTP(secret)

        return Response(
            {
                "mfa_secret": secret,
                "mfa_enabled": False,
                "enrollment_pending": True,
                "qr_code_url": totp.provisioning_uri(user.email, issuer_name="Arna SSO"),
            }
        )


class DisableMFAView(APIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="Disable MFA for the user. Requires either current password OR valid TOTP code.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "password": openapi.Schema(
                    type=openapi.TYPE_STRING,
                    description="Current account password (optional if TOTP is provided)",
                ),
                "totp": openapi.Schema(
                    type=openapi.TYPE_STRING,
                    description="Current 6-digit TOTP code (optional if password is provided)",
                ),
            },
        ),
        responses={
            200: openapi.Response(
                description="MFA disabled successfully",
                examples={
                    "application/json": {
                        "message": "MFA has been disabled.",
                    }
                },
            ),
            400: "Password/TOTP missing or invalid, or MFA already disabled",
            401: "Unauthorized",
        },
    )
    @transaction.atomic
    def post(self, request):
        user = User.objects.select_for_update().get(pk=request.user.pk)

        if not user.mfa_secret:
            return Response(
                {"error": "MFA is already disabled."},
                status=status.HTTP_400_BAD_REQUEST
            )

        password = request.data.get("password")
        totp_code = request.data.get("totp")

        if not password and not totp_code:
            return Response(
                {"error": "Provide either password or TOTP code to disable MFA."},
                status=status.HTTP_400_BAD_REQUEST
            )

        authenticated = False

        if password and user.check_password(password):
            authenticated = True

        if not authenticated and totp_code:
            totp = pyotp.TOTP(user.mfa_secret)
            if totp.verify(totp_code, valid_window=1):
                authenticated = True

        if not authenticated:
            return Response(
                {"error": "Invalid password or TOTP code."},
                status=status.HTTP_400_BAD_REQUEST
            )

        user.mfa_secret = None
        user.mfa_enabled = False
        user.save(update_fields=["mfa_secret", "mfa_enabled"])
        from .models import MFAState
        MFAState.objects.filter(user=user).update(pending_secret="", pending_expires_at=None)
        from audit_logging.models import AuditLog
        AuditLog.objects.create(user=user, action="mfa_disabled", metadata={})

        # Emit signal (optional, but good practice for audit logs if we had them here)
        # For now just return success

        return Response(
            {"message": "MFA has been disabled."},
            status=status.HTTP_200_OK
        )


class MFAStatusView(APIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="Get MFA status for the authenticated user.",
        responses={
            200: openapi.Response(
                description="MFA status",
                examples={
                    "application/json": {
                        "mfa_enabled": True
                    }
                },
            ),
            401: "Unauthorized",
        },
    )
    def get(self, request):
        return Response(
            {"mfa_enabled": bool(request.user.mfa_secret)},
            status=status.HTTP_200_OK,
        )


class MFAAwareLoginView(APIView):
    @swagger_auto_schema(
        operation_description="Handle MFA-aware login. Prompt for MFA if enabled.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "email": openapi.Schema(
                    type=openapi.TYPE_STRING, description="User email"
                ),
                "password": openapi.Schema(
                    type=openapi.TYPE_STRING, description="User password"
                ),
            },
            required=["email", "password"],
        ),
        responses={
            200: openapi.Response(
                description="MFA required or JWT tokens returned",
                examples={
                    "application/json": {
                        "mfa_required": True,
                        "message": "MFA is required. Please provide your MFA token.",
                    }
                },
            ),
            400: "Invalid credentials",
        },
    )
    def post(self, request, *args, **kwargs):
        email = request.data.get("email")
        password = request.data.get("password")

        user = authenticate(request, email=email, password=password)

        if user is not None:
            if user.mfa_secret:
                # Emit signal for MFA login attempt
                mfa_login_attempt.send(
                    sender=self.__class__, user=user, metadata={"mfa_required": True}
                )

                # MFA is enabled, send response to prompt MFA token
                pre_auth_token = PreAuthTokenSerializer.get_token(user)
                return Response(
                    {
                        "mfa_required": True,
                        "message": "MFA is required. Please provide your MFA token.",
                        "token": pre_auth_token,
                    },
                    status=status.HTTP_200_OK,
                )
            else:
                # Emit signal to log login asynchronously
                user_logged_in.send(
                    sender=self.__class__, user=user, metadata={"email": user.email}
                )
                return Response(interactive_login_payload(user), status=status.HTTP_200_OK)
        else:
            return Response(
                {"error": "Invalid credentials"}, status=status.HTTP_400_BAD_REQUEST
            )


class MFAVerifyView(APIView):
    permission_classes = [AllowAny]
    # Valid challenges use a shared per-account DB limit below. Traffic from
    # service-token/device endpoints must not exhaust the MFA login budget.
    throttle_classes = []

    throttle_scope = 'mfa_verify'
    
    @swagger_auto_schema(
        operation_description="Verify MFA token using a Pre-Auth Token from the previous step.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "token": openapi.Schema(
                    type=openapi.TYPE_STRING, description="Pre-Auth Token (received from Login step)"
                ),
                "mfa_token": openapi.Schema(
                    type=openapi.TYPE_STRING, description="6-digit MFA Code"
                ),
            },
            required=["token", "mfa_token"],
        ),
        responses={
            200: openapi.Response(
                description="MFA verified, JWT tokens returned",
                examples={
                    "application/json": {
                        "refresh": "eyJ...",
                        "access": "eyJ...",
                    }
                },
            ),
            400: "Invalid Token or Code",
            401: "Token Expired or Invalid",
        },
    )
    def post(self, request, *args, **kwargs):
        if not isinstance(request.data, dict):
            limit_invalid_challenge(request)
            return Response({"error": "invalid", "detail": "Expected a JSON object."}, status=400)
        pre_auth_token = request.data.get("token")
        # Compatibility for the existing authenticated profile confirmation UI.
        if not pre_auth_token and request.user.is_authenticated:
            return MFAConfirmView().post(request)
        if not isinstance(pre_auth_token, str) or len(pre_auth_token) > 8192:
            limit_invalid_challenge(request)
            return Response({"error": "invalid_session", "detail": "Login again to start MFA verification."}, status=401)
        try:
            claims = UntypedToken(pre_auth_token)
            if claims.get("type") != "pre_auth" or not claims.get("jti") or not claims.get("mfa_fingerprint"):
                raise ValueError("Wrong challenge type")
            user = User.objects.get(pk=claims.get("user_id"), is_active=True)
        except (TokenError, ValueError, TypeError, ValidationError, User.DoesNotExist):
            limit_invalid_challenge(request)
            return Response({"error": "invalid_session", "detail": "Invalid or expired MFA session. Please login again."}, status=401)
        error, wait = verify_factor(user.pk, request.data.get("mfa_token"), challenge=claims)
        if error:
            return mfa_failure(error, wait)
        user.refresh_from_db()
        return Response(interactive_login_payload(user))


def mfa_failure(error, wait=None):
    if wait:
        raise Throttled(wait=wait, detail="Too many MFA attempts for this account. Try again later.")
    details = {
        "invalid_session": "Invalid or expired MFA session. Please login again.",
        "invalid_mfa_code": "Invalid or already used authenticator code. Wait for a new code.",
        "already_enabled": "MFA is already enabled.",
        "enrollment_expired": "MFA setup has expired. Generate a new QR code.",
    }
    return Response({"error": error, "detail": details[error]}, status=401 if error == "invalid_session" else 400)


class MFAConfirmView(APIView):
    permission_classes = [IsAuthenticated]
    throttle_classes = []

    @swagger_auto_schema(
        operation_description="Confirm the authenticated user's pending MFA setup. Does not issue login tokens.",
        request_body=openapi.Schema(type=openapi.TYPE_OBJECT, required=["mfa_token"], properties={
            "mfa_token": openapi.Schema(type=openapi.TYPE_STRING, description="Current six-digit authenticator code"),
        }),
        responses={200: "MFA enabled", 400: "Invalid code or expired setup", 401: "Authentication required", 429: "Account attempt limit; respect Retry-After"},
    )
    def post(self, request):
        if not isinstance(request.data, dict):
            return Response({"error": "invalid", "detail": "Expected a JSON object."}, status=400)
        error, wait = verify_factor(request.user.pk, request.data.get("mfa_token"), enrollment=True)
        if error:
            return mfa_failure(error, wait)
        return Response({"mfa_enabled": True, "message": "MFA has been enabled."})


class VerifyEmailView(APIView):
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_description="Verify the email with OTP.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'email': openapi.Schema(type=openapi.TYPE_STRING, description='Email address'),
                'otp': openapi.Schema(type=openapi.TYPE_STRING, description='6-digit OTP'),
            },
            required=['email', 'otp']
        ),
        responses={
            200: openapi.Response(description="Email verified successfully."),
            400: "Invalid OTP or expired OTP.",
            404: "User not found.",
        },
    )
    @transaction.atomic
    def post(self, request):
        email = request.data.get("email")
        otp = request.data.get("otp")
        if not isinstance(email, str) or not isinstance(otp, str):
            return Response({"error": "Invalid email or OTP."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            user = User.objects.select_for_update().get(email=email)
            if matches_otp(user, otp, purpose=EMAIL_ACTIVATION, recipient=user.email):
                user.is_active = True
                clear_otp(user)
                user.save()

                return Response({"message": "Email verified successfully."})
            return Response({"error": "Invalid OTP or expired OTP."}, status=status.HTTP_400_BAD_REQUEST)

        except User.DoesNotExist:
            return Response({"error": "User not found."}, status=status.HTTP_404_NOT_FOUND)


class ResendOTPView(APIView):
    @swagger_auto_schema(
        operation_description="Resend OTP to user's email. Can only be done 5 minutes after the last OTP was sent.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'email': openapi.Schema(type=openapi.TYPE_STRING, description='User email'),
            },
            required=['email'],
        ),
        responses={
            200: openapi.Response(description="OTP resent successfully."),
            400: "Bad Request (e.g., OTP sent too recently, user already verified)",
            404: "User not found",
        },
    )
    def post(self, request):
        # Functionality remains the same as above
        email = request.data.get("email")

        try:
            user = User.objects.get(email=email)

            if user.is_active:
                return Response({"error": "User is already verified."}, status=status.HTTP_400_BAD_REQUEST)

            if user.last_otp_sent and now() - user.last_otp_sent < timedelta(minutes=5):
                time_remaining = 5 - (now() - user.last_otp_sent).seconds // 60
                return Response(
                    {"error": f"Please wait {time_remaining} minutes before resending OTP."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            from django_q.tasks import async_task
            from authentication.signals import send_otp_email as send_otp
            async_task(send_otp, user.email)

            return Response({"message": "OTP resent successfully."}, status=status.HTTP_200_OK)

        except User.DoesNotExist:
            return Response({"error": "User not found."}, status=status.HTTP_404_NOT_FOUND)

class PasswordResetRequestView(APIView):
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_description="Request a password reset OTP email.",
        request_body=PasswordResetRequestSerializer,
        responses={
            200: openapi.Response(description="Password reset OTP sent if user exists."),
        },
    )
    def post(self, request):
        serializer = PasswordResetRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"]
        try:
            user = User.objects.get(email=email)
            # Use async_task to send OTP email, matching registration flow
            from django_q.tasks import async_task
            from authentication.signals import send_otp_email as send_otp
            async_task(send_otp, user.email, PASSWORD_RESET)
            # Audit log
            from audit_logging.models import AuditLog
            AuditLog.objects.create(user=user, action="password_reset_requested", metadata={"email": email})
        except User.DoesNotExist:
            pass  # Do not reveal if user exists
        return Response({"message": "If the email exists, a password reset OTP has been sent."}, status=status.HTTP_200_OK)

class PasswordResetConfirmView(APIView):
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_description="Confirm password reset with OTP and set new password.",
        request_body=PasswordResetConfirmSerializer,
        responses={
            200: openapi.Response(description="Password has been reset successfully."),
            400: "Invalid OTP or user.",
        },
    )
    @transaction.atomic
    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"]
        otp = serializer.validated_data["otp"]
        new_password = serializer.validated_data["new_password"]
        try:
            user = User.objects.select_for_update().get(email=email)
            if matches_otp(user, otp, purpose=PASSWORD_RESET, recipient=user.email):
                user.set_password(new_password)
                clear_otp(user)
                user.save()
                # Audit log
                from audit_logging.models import AuditLog
                AuditLog.objects.create(user=user, action="password_reset_confirmed", metadata={})
                return Response({"message": "Password has been reset successfully."}, status=status.HTTP_200_OK)
            return Response({"error": "Invalid OTP or expired OTP."}, status=status.HTTP_400_BAD_REQUEST)
        except User.DoesNotExist:
            return Response({"error": "Invalid OTP or user."}, status=status.HTTP_400_BAD_REQUEST)

class ChangePasswordView(APIView):
    permission_classes = [ ]  # Will use IsAuthenticated below

    @swagger_auto_schema(
        operation_description="Change password for authenticated user.",
        request_body=ChangePasswordSerializer,
        responses={
            200: openapi.Response(description="Password changed successfully."),
            400: "Invalid old password.",
        },
    )
    def post(self, request):
        from rest_framework.permissions import IsAuthenticated
        self.permission_classes = [IsAuthenticated]
        self.check_permissions(request)
        serializer = ChangePasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = request.user
        old_password = serializer.validated_data["old_password"]
        new_password = serializer.validated_data["new_password"]
        if not user.check_password(old_password):
            return Response({"error": "Invalid old password."}, status=status.HTTP_400_BAD_REQUEST)
        user.set_password(new_password)
        user.save()
        # Audit log
        from audit_logging.models import AuditLog
        AuditLog.objects.create(user=user, action="password_changed", metadata={})
        return Response({"message": "Password changed successfully."}, status=status.HTTP_200_OK)

class GoogleLoginView(APIView):
    @swagger_auto_schema(
        operation_description="Handle Google Login.",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "token": openapi.Schema(
                    type=openapi.TYPE_STRING, description="Google Token"
                ),
            },
            required=["token"],
        ),
    )

    def post(self, request, *args, **kwargs):
        token = request.data.get("token")

        if not isinstance(token, str) or not token or len(token) > 8192:
            return Response({"error": "Missing Google token"}, status=status.HTTP_400_BAD_REQUEST)

        audience = settings.SSO_GOOGLE_CLIENT_ID
        if not audience:
            return Response({"error": "Google sign-in is unavailable"}, status=503)
        try:
            transport = requests.Request()
            idinfo = id_token.verify_oauth2_token(
                token, lambda *args, **kwargs: transport(*args, **dict(kwargs, timeout=8)), audience=audience,
            )
            email_claim = idinfo.get("email")
            email = email_claim.strip().lower() if isinstance(email_claim, str) else ""
            picture = idinfo.get("picture")
            name = idinfo.get("name")

            # Existing SSO identities are matched by email, so require a Google-
            # hosted mailbox rather than trusting third-party email aliases.
            domain = email.rpartition("@")[2]
            if ("@" not in email or not domain or not idinfo.get("sub") or idinfo.get("email_verified") is not True
                    or (domain != "gmail.com" and idinfo.get("hd") != domain)):
                return Response({"error": "Use a verified Gmail or Google Workspace account, or another sign-in method."}, status=403)

            matching = list(User.objects.filter(email__iexact=email)[:2])
            if len(matching) > 1:
                return Response({"error": "Multiple accounts match this email. Use another sign-in method."}, status=409)
            user = matching[0] if matching else User.objects.get_or_create(
                email=email, defaults={"is_active": True, "password": make_password(None)},
            )[0]
            if not user.is_active:
                return Response({"error": "Account is not active."}, status=403)

            # Update or create UserProfile in one step
            profile, _ = UserProfile.objects.update_or_create(
                user=user,
                defaults={
                    "profile_picture": picture or "",
                    "full_name": name or "",
                },
            )

            # Check if MFA is enabled
            if user.mfa_secret:
                # Emit signal for MFA login attempt
                mfa_login_attempt.send(
                    sender=self.__class__, user=user, metadata={"mfa_required": True, "method": "google"}
                )
                pre_auth_token = PreAuthTokenSerializer.get_token(user)
                return Response(
                    {
                        "mfa_required": True,
                        "message": "MFA is required. Please provide your MFA token.",
                        "token": pre_auth_token,
                    },
                    status=status.HTTP_200_OK,
                )

            user_logged_in.send(
                sender=self.__class__, user=user, metadata={"email": email}
            )
            return Response(
                {
                    **interactive_login_payload(user),
                    "email": email,
                    "full_name": profile.full_name,
                },
                status=status.HTTP_200_OK,
            )

        except TransportError:
            return Response({"error": "Google sign-in is temporarily unavailable"}, status=503)
        except (ValueError, GoogleAuthError):
            return Response({"error": "Invalid Google token"}, status=status.HTTP_400_BAD_REQUEST)

from django.shortcuts import render

def homepage(request):
    return render(request, 'homepage.html')

class ManageUserView(APIView):
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="Get details of the currently authenticated user.",
        responses={
            200: UserSerializer(),
            401: "Unauthorized",
        },
    )
    def get(self, request):
        serializer = UserSerializer(request.user)
        return Response(serializer.data)

    @swagger_auto_schema(
        operation_description="Update details of the currently authenticated user.",
        request_body=UserSerializer,
        responses={
            200: UserSerializer(),
            400: "Bad Request",
            401: "Unauthorized",
        },
    )
    def patch(self, request):
        user = request.user
        serializer = UserSerializer(user, data=request.data, partial=True)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
