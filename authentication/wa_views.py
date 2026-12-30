from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils.timezone import now
from django_q.tasks import async_task
from drf_yasg import openapi
from drf_yasg.utils import swagger_auto_schema
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from authentication.browser_auth import stamp_browser_auth
from authentication.libs.utils import generate_otp, send_otp_to_n8n, send_otp_whatsapp
from authentication.models import TrustedRegistration, User
from authentication.otp_purpose import (
    OTP_FIELDS, WA_LINK, WA_LOGIN, WA_REGISTER, clear_otp,
    matches_otp, otp_pending, set_otp,
)
from authentication.phone_policy import canonical_phone_number
from authentication.serializers import (
    WASendLinkOTPSerializer,
    WAVerifyLinkSerializer,
    WARegisterRequestSerializer,
    WARegisterVerifySerializer,
    WASendOTPSerializer,
    WAVerifyOTPSerializer,
    WAReverseSendLinkOTPSerializer,
    WAReverseRegisterRequestSerializer,
    WAReverseSendOTPSerializer,
    PreAuthTokenSerializer,
    MyTokenObtainPairSerializer,
)

def _strict_phone_policy():
    return getattr(settings, "SSO_REQUIRE_VERIFIED_PHONE", False)


def _queue_otp(sender, phone, otp):
    transaction.on_commit(lambda: async_task(sender, phone, otp))


def _registration_email(phone, supplied_email):
    if supplied_email and not _strict_phone_policy():
        return supplied_email
    return f"wa_{phone}@arnatech.local"


def _trusted_phone_signup(user):
    return TrustedRegistration.objects.filter(user=user, user_created=True).exists()


def _eligible_for_wa_login(user):
    if not _strict_phone_policy() or user.is_active:
        return True
    return (
        not user.phone_verified and not user.has_usable_password()
        and (user.email.endswith("@arnatech.local") or _trusted_phone_signup(user))
    )


def _issue_link_otp(user_id, phone, sender, *, reverse=False):
    with transaction.atomic():
        user = User.objects.select_for_update().get(pk=user_id)
        if not user.is_active:
            return Response({"error": "Account is not active"}, status=403)
        if user.last_otp_sent and now() - user.last_otp_sent < timedelta(minutes=5):
            wait = 5 - (now() - user.last_otp_sent).seconds // 60
            return Response({"error": f"Please wait {wait} minutes before resending OTP."}, status=429)
        if User.objects.filter(phone_number=phone).exclude(pk=user_id).exists():
            return Response({"error": "Phone number already linked to another account"}, status=400)
        otp = generate_otp()
        set_otp(user, otp, purpose=WA_LINK, recipient=phone)
        user.save(update_fields=[*OTP_FIELDS, "last_otp_sent"])
        _queue_otp(sender, phone, otp)
    if reverse:
        return Response({
            "message": "OTP data sent to n8n. Please initiate chat via WhatsApp link.",
            "phone": phone,
            "method": "reverse",
        })
    return Response({"message": "OTP sent to WhatsApp", "phone": phone})


def _start_wa_registration(phone, supplied_email, sender, *, reverse=False):
    email = _registration_email(phone, supplied_email)
    try:
        with transaction.atomic():
            pending = User.objects.select_for_update().filter(phone_number=phone).first()
            if pending is not None:
                if (not _strict_phone_policy() or pending.is_active or pending.phone_verified
                        or pending.has_usable_password() or pending.otp_purpose != WA_REGISTER):
                    return Response({"error": "Phone number already registered"}, status=400)
                if pending.last_otp_sent and now() - pending.last_otp_sent < timedelta(minutes=5):
                    return Response({"error": "Please wait before requesting a new OTP."}, status=429)
                user = pending
            else:
                if User.objects.filter(email=email).exists():
                    return Response({"error": "Email already registered"}, status=400)
                user = User.objects.create_user(
                    email=email, password=None, phone_number=phone, is_active=False,
                )
            otp = generate_otp()
            set_otp(user, otp, purpose=WA_REGISTER, recipient=phone)
            user.save(update_fields=[*OTP_FIELDS, "last_otp_sent"])
            _queue_otp(sender, phone, otp)
    except IntegrityError:
        return Response({"error": "Phone number or email already registered"}, status=400)
    if reverse:
        return Response({
            "message": "OTP data sent to n8n. Please initiate chat via WhatsApp link.",
            "phone": phone,
            "method": "reverse",
        })
    return Response({"message": "OTP sent to WhatsApp", "phone": phone})


def _wa_authenticated_response(user, *, registered=False):
    if user.mfa_secret:
        return Response({
            "mfa_required": True,
            "message": "MFA is required. Please provide your MFA token.",
            "token": PreAuthTokenSerializer.get_token(user),
            "email": user.email,
        })
    refresh = MyTokenObtainPairSerializer.get_token(user)
    access = refresh.access_token
    if registered:
        return Response({
            "message": "Account activated successfully",
            "refresh": str(refresh),
            "access": str(access),
        })
    return Response({"refresh": str(refresh), "access": stamp_browser_auth(access, user)})


class WASendLinkOTPView(APIView):
    """
    Link WhatsApp number to existing authenticated user account.
    Send OTP to verify phone ownership.
    """
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        request_body=WASendLinkOTPSerializer,
        operation_description="Send OTP to link WhatsApp number to authenticated user.",
        responses={
            200: openapi.Response(description="OTP sent to WhatsApp"),
            400: "Invalid phone number or phone already in use",
            429: "Too many requests, wait before resending",
        },
    )
    def post(self, request):
        serializer = WASendLinkOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        if not phone:
            return Response({"error": "Invalid phone number format"}, status=400)
        return _issue_link_otp(request.user.pk, phone, send_otp_whatsapp)


class WAVerifyLinkView(APIView):
    """
    Verify OTP and link WhatsApp number to user account.
    """
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        request_body=WAVerifyLinkSerializer,
        operation_description="Verify OTP to link WhatsApp number.",
        responses={
            200: openapi.Response(description="Phone number linked successfully"),
            400: "Invalid or expired OTP",
        },
    )
    def post(self, request):
        serializer = WAVerifyLinkSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        otp = serializer.validated_data["otp"]
        try:
            with transaction.atomic():
                user = User.objects.select_for_update().get(pk=request.user.pk)
                if not user.is_active:
                    return Response({"error": "Account is not active"}, status=403)
                phone = canonical_phone_number(user.pending_phone)
                if not phone:
                    return Response({"error": "No pending phone number to verify"}, status=400)
                if not matches_otp(user, otp, purpose=WA_LINK, recipient=phone):
                    return Response({"error": "Invalid or expired OTP"}, status=400)
                user.phone_number = phone
                user.phone_verified = True
                clear_otp(user)
                user.save(update_fields=[*OTP_FIELDS, "phone_number", "phone_verified"])
        except IntegrityError:
            return Response({"error": "Phone number already linked to another account"}, status=400)
        return Response({"message": "Phone number linked successfully", "phone": phone})


class WARegisterRequestView(APIView):
    """
    Register new user with WhatsApp number (with optional email).
    """
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        request_body=WARegisterRequestSerializer,
        operation_description="Register new user with WhatsApp. Send OTP for verification.",
        responses={
            200: openapi.Response(description="OTP sent to WhatsApp"),
            400: "Invalid data or phone already in use",
        },
    )
    def post(self, request):
        serializer = WARegisterRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        if not phone:
            return Response({"error": "Invalid phone number format"}, status=400)
        return _start_wa_registration(phone, serializer.validated_data.get("email", "").strip(), send_otp_whatsapp)


class WARegisterVerifyView(APIView):
    """
    Verify OTP and activate user account registered via WhatsApp.
    """
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        request_body=WARegisterVerifySerializer,
        operation_description="Verify OTP to activate account and receive JWT tokens.",
        responses={
            200: openapi.Response(
                description="Account activated, JWT tokens returned",
                examples={
                    "application/json": {
                        "message": "Account activated successfully",
                        "refresh": "eyJhbGciOiJIUzI1...",
                        "access": "eyJhbGciOiJIUzI1...",
                    }
                },
            ),
            400: "Invalid or expired OTP",
            404: "User not found",
        },
    )
    def post(self, request):
        serializer = WARegisterVerifySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        if not phone:
            return Response({"error": "Invalid phone number format"}, status=400)
        otp = serializer.validated_data["otp"]
        try:
            with transaction.atomic():
                user = User.objects.select_for_update().filter(phone_number=phone).first()
                if user is None:
                    return Response({"error": "User not found"}, status=404)
                strict = _strict_phone_policy()
                if (strict and (user.is_active or user.phone_verified or user.has_usable_password())
                        or not matches_otp(user, otp, purpose=WA_REGISTER, recipient=phone)):
                    return Response({"error": "Invalid or expired OTP"}, status=400)
                # An OTP sent to WhatsApp proves the phone. A pending legacy
                # signup must not also attach an unverified email to it.
                if strict and not user.email.endswith("@arnatech.local") and not _trusted_phone_signup(user):
                    user.email = _registration_email(phone, "")
                    if User.objects.filter(email=user.email).exclude(pk=user.pk).exists():
                        user.email = f"wa_{phone}_{user.pk.hex}@arnatech.local"
                user.is_active = True
                user.phone_verified = True
                clear_otp(user)
                user.save(update_fields=[*OTP_FIELDS, "email", "is_active", "phone_verified"])
                return _wa_authenticated_response(user, registered=True)
        except IntegrityError:
            return Response({"error": "Could not finish WhatsApp signup. Please try again."}, status=409)


class WASendOTPView(APIView):
    """
    Send OTP to WhatsApp for login (existing verified phone).
    """
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        request_body=WASendOTPSerializer,
        operation_description="Send OTP to WhatsApp for login.",
        responses={
            200: openapi.Response(description="OTP sent if phone is registered"),
        },
    )
    def post(self, request):
        serializer = WASendOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        generic = {"message": "If the phone number is registered, OTP has been sent."}
        if not phone:
            return Response(generic)
        with transaction.atomic():
            user = User.objects.select_for_update().filter(phone_number=phone, phone_verified=True).first()
            if (user is None or (_strict_phone_policy() and not user.is_active)
                    or (user.last_otp_sent and now() - user.last_otp_sent < timedelta(minutes=5))):
                return Response(generic)
            otp = generate_otp()
            set_otp(user, otp, purpose=WA_LOGIN, recipient=phone)
            user.save(update_fields=[*OTP_FIELDS, "last_otp_sent"])
            _queue_otp(send_otp_whatsapp, phone, otp)
        return Response(generic)


class WAVerifyOTPView(APIView):
    """
    Verify OTP and login via WhatsApp.
    """
    permission_classes = [AllowAny]
    # RajasaNagara proxies resident requests through a shared server IP.
    # Keep OTP validation and MFA, but do not apply the shared-IP DRF quota.
    throttle_classes = []

    @swagger_auto_schema(
        request_body=WAVerifyOTPSerializer,
        operation_description="Verify OTP and receive JWT tokens for login.",
        responses={
            200: openapi.Response(
                description="Login successful, JWT tokens returned",
                examples={
                    "application/json": {
                        "refresh": "eyJhbGciOiJIUzI1...",
                        "access": "eyJhbGciOiJIUzI1...",
                    }
                },
            ),
            400: "Invalid or expired OTP",
            404: "User not found",
        },
    )
    def post(self, request):
        serializer = WAVerifyOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        if not phone:
            return Response({"error": "Invalid phone number format"}, status=400)
        otp = serializer.validated_data["otp"]
        with transaction.atomic():
            user = User.objects.select_for_update().filter(phone_number=phone).first()
            if user is None or not _eligible_for_wa_login(user):
                return Response({"error": "Invalid credentials"}, status=400)
            if not matches_otp(user, otp, purpose=WA_LOGIN, recipient=phone):
                return Response({"error": "Invalid or expired OTP"}, status=400)
            user.is_active = True
            user.phone_verified = True
            clear_otp(user)
            user.save(update_fields=[*OTP_FIELDS, "is_active", "phone_verified"])
            return _wa_authenticated_response(user)


# ============================================================================
# Reverse WA OTP Views (n8n webhook method - user must initiate chat)
# ============================================================================

class WAReverseSendLinkOTPView(APIView):
    """
    Link WhatsApp number to existing authenticated user account using reverse OTP.
    Send OTP data to n8n webhook instead of pushing via WAHA.
    User must initiate chat to receive OTP.
    """
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        request_body=WAReverseSendLinkOTPSerializer,
        operation_description="Send OTP data to n8n webhook for reverse WA authentication. User must initiate chat.",
        responses={
            200: openapi.Response(description="OTP data sent to n8n webhook"),
            400: "Invalid phone number or phone already in use",
            429: "Too many requests, wait before resending",
        },
    )
    def post(self, request):
        serializer = WAReverseSendLinkOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        if not phone:
            return Response({"error": "Invalid phone number format"}, status=400)
        return _issue_link_otp(request.user.pk, phone, send_otp_to_n8n, reverse=True)


class WAReverseRegisterRequestView(APIView):
    """
    Register new user with WhatsApp number using reverse OTP (n8n webhook method).
    Send OTP data to n8n instead of pushing via WAHA.
    User must initiate chat to receive OTP.
    """
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        request_body=WAReverseRegisterRequestSerializer,
        operation_description="Register new user with WhatsApp using reverse OTP. Send OTP data to n8n webhook.",
        responses={
            200: openapi.Response(description="OTP data sent to n8n webhook"),
            400: "Invalid data or phone already in use",
        },
    )
    def post(self, request):
        serializer = WAReverseRegisterRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        if not phone:
            return Response({"error": "Invalid phone number format"}, status=400)
        return _start_wa_registration(
            phone, serializer.validated_data.get("email", "").strip(), send_otp_to_n8n, reverse=True,
        )


class WAReverseSendOTPView(APIView):
    """
    Send OTP data to n8n webhook for login/register using reverse WA OTP authentication.
    User must initiate chat to receive OTP.
    If phone number is not registered, automatically register the user.
    """
    permission_classes = [AllowAny]
    # Match WhatsApp verification: the application's shared IP must not
    # exhaust the anonymous quota for all residents during an election.
    throttle_classes = []

    @swagger_auto_schema(
        request_body=WAReverseSendOTPSerializer,
        operation_description="Send OTP data to n8n webhook for reverse WA login/register. User must initiate chat. Auto-registers if phone not found.",
        responses={
            200: openapi.Response(description="OTP data sent to n8n webhook"),
        },
    )
    def post(self, request):
        serializer = WAReverseSendOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        phone = canonical_phone_number(serializer.validated_data["phone"])
        if not phone:
            return Response({"error": "Invalid phone number format"}, status=400)
        supplied_email = serializer.validated_data.get("email", "").strip()
        try:
            with transaction.atomic():
                user = User.objects.select_for_update().filter(phone_number=phone).first()
                if not user:
                    email = _registration_email(phone, supplied_email)
                    if User.objects.filter(email=email).exists():
                        email = f"wa_{phone}_{now().timestamp()}@arnatech.local"
                    user = User.objects.create_user(
                        email=email, password=None, phone_number=phone, is_active=False,
                    )
                elif not _eligible_for_wa_login(user):
                    return Response({"error": "Invalid credentials"}, status=400)
                elif (not _strict_phone_policy() and supplied_email and user.email.endswith("@arnatech.local")
                      and not User.objects.filter(email=supplied_email).exclude(pk=user.pk).exists()):
                    user.email = supplied_email
                    user.save(update_fields=["email"])
                recent = user.last_otp_sent and now() - user.last_otp_sent < timedelta(minutes=5)
                resent = bool(recent and otp_pending(user, purpose=WA_LOGIN, recipient=phone, allow_legacy=False))
                if resent:
                    otp = user.otp
                elif recent and user.otp:
                    return Response({"error": "Please wait before requesting a new OTP."}, status=429)
                else:
                    otp = generate_otp()
                    set_otp(user, otp, purpose=WA_LOGIN, recipient=phone)
                    user.save(update_fields=[*OTP_FIELDS, "last_otp_sent"])
        except IntegrityError:
            return Response({"error": "Could not start WhatsApp sign-in. Please try again."}, status=409)

        # The reverse workflow sends only after the transaction commits.
        try:
            send_otp_to_n8n(phone, otp)
        except Exception:
            return Response({"error": "Unable to prepare WhatsApp OTP verification. Please try again."}, status=502)
        message = (
            "Existing OTP data has been sent to n8n. Please wait before requesting a new OTP."
            if resent else "OTP data has been sent to n8n. Please initiate chat via WhatsApp link."
        )
        return Response({"message": message, "phone": phone, "method": "reverse"})
