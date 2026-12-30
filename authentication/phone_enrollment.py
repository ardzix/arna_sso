"""Restricted verification of a phone after successful human authentication."""
import re
import secrets
from datetime import timedelta
from math import ceil

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from drf_yasg import openapi
from drf_yasg.utils import swagger_auto_schema
from requests import RequestException
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import SimpleRateThrottle
from rest_framework.views import APIView

from .browser_auth import remember_fingerprint, stamp_browser_auth
from .libs.utils import generate_otp, send_otp_to_n8n
from .models import PhoneEnrollment, PhoneEnrollmentDeliveryBucket, User, UserBrowserSecurityState
from .phone_policy import canonical_phone_number, has_verified_phone
from .remember_me import _locked_security_state, secret_hash

ENROLLMENT_LIFETIME = timedelta(minutes=15)
OTP_LIFETIME = timedelta(minutes=10)
SEND_WINDOW = timedelta(minutes=15)
RESEND_SECONDS = 60
MAX_SENDS = 4
MAX_GUESSES = 5
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{64}")
OTP_PATTERN = re.compile(r"[0-9]{6}")


@transaction.atomic
def phone_enrollment_response(user, *, generation):
    """Issue a credential accepted only at the phone enrollment endpoints."""
    security = _locked_security_state(user)
    current_user = User.objects.select_for_update().filter(pk=user.pk).first()
    fingerprint = remember_fingerprint(user)
    if (current_user is None or not current_user.is_active or security.generation != generation
            or not constant_time_compare(fingerprint, remember_fingerprint(current_user))):
        raise PermissionDenied("Masuk kembali untuk memverifikasi nomor HP.")
    if has_verified_phone(current_user):
        return {}

    token = secrets.token_urlsafe(48)
    PhoneEnrollment.objects.update_or_create(
        user=current_user,
        defaults={
            "token_hash": secret_hash(token),
            "expires_at": timezone.now() + ENROLLMENT_LIFETIME,
            "fingerprint": fingerprint,
            "generation": generation,
            "pending_phone": "",
            "otp_digest": "",
            "otp_expires_at": None,
            "attempts": 0,
        },
    )
    return {"phone_enrollment_token": token}


def _locked_enrollment(raw_token):
    if not isinstance(raw_token, str) or not TOKEN_PATTERN.fullmatch(raw_token):
        return None, None

    token_hash = secret_hash(raw_token)
    proof = PhoneEnrollment.objects.filter(token_hash=token_hash).first()
    if proof is None or proof.expires_at <= timezone.now():
        return None, None

    # Use the same lock order as browser bootstrap and revocation.
    security = UserBrowserSecurityState.objects.select_for_update().filter(user_id=proof.user_id).first()
    if security is None:
        return None, None
    user = User.objects.select_for_update().filter(pk=proof.user_id).first()
    proof = PhoneEnrollment.objects.select_for_update().filter(pk=proof.pk, token_hash=token_hash).first()
    if (proof is None or proof.expires_at <= timezone.now() or user is None or not user.is_active
            or proof.generation != security.generation or has_verified_phone(user)
            or not constant_time_compare(proof.fingerprint, remember_fingerprint(user))):
        return None, None
    return proof, user


def _otp_digest(proof, phone, otp):
    return salted_hmac(
        "arna.sso.phone-enrollment.otp.v1", f"{proof.token_hash}:{phone}:{otp}", algorithm="sha256",
    ).hexdigest()


def _problem(code, detail, status, retry_after=None):
    data = {"error": code, "detail": detail}
    headers = {}
    if retry_after is not None:
        data["retry_after"] = retry_after
        headers["Retry-After"] = str(retry_after)
    return Response(data, status=status, headers=headers)


def _expired():
    return _problem(
        "phone_enrollment_expired", "Sesi verifikasi nomor HP berakhir. Silakan masuk kembali.", 401,
    )


def _phone_unavailable():
    return _problem("phone_unavailable", "Nomor HP ini tidak dapat digunakan.", 409)


def _wait(until, now):
    return max(0, ceil((until - now).total_seconds()))


def reserve_otp_delivery(kind, destination, now):
    # Keep the existing WhatsApp bucket shared by enrollment and account changes.
    salt = "arna.sso.phone-enrollment.delivery.v1" if kind == "phone" else "arna.sso.identity.email.delivery.v1"
    destination_hash = salted_hmac(salt, destination, algorithm="sha256").hexdigest()
    delivery, _ = PhoneEnrollmentDeliveryBucket.objects.select_for_update().get_or_create(
        phone_hash=destination_hash, defaults={"window_started_at": now},
    )
    if delivery.window_started_at + SEND_WINDOW <= now:
        delivery.window_started_at, delivery.send_count = now, 0
    if delivery.send_count >= MAX_SENDS:
        return _wait(delivery.window_started_at + SEND_WINDOW, now)
    delivery.send_count += 1
    delivery.save(update_fields=("window_started_at", "send_count"))
    return 0


def _throttled(wait):
    return _problem("phone_enrollment_throttled", "Tunggu sebelum meminta atau memasukkan kode lagi.", 429, wait)


def _delivery_unavailable(retry_after=None):
    return _problem(
        "phone_delivery_unavailable", "Verifikasi WhatsApp sedang tidak tersedia. Coba lagi sebentar lagi.",
        503, retry_after,
    )


class PhoneEnrollmentIPThrottle(SimpleRateThrottle):
    scope = "phone_enrollment_ip"
    rate = "40/min"

    def get_cache_key(self, request, view):
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


@method_decorator(never_cache, name="dispatch")
class PhoneEnrollmentView(APIView):
    authentication_classes = ()
    permission_classes = (AllowAny,)
    throttle_classes = (PhoneEnrollmentIPThrottle,)


class PhoneEnrollmentRequestView(PhoneEnrollmentView):
    @swagger_auto_schema(
        operation_description="Prepare a reverse WhatsApp OTP for optional phone enrollment. Open the returned chat link to receive the code.",
        security=[],
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            required=["phone_enrollment_token", "phone_number"],
            properties={
                "phone_enrollment_token": openapi.Schema(type=openapi.TYPE_STRING),
                "phone_number": openapi.Schema(type=openapi.TYPE_STRING, max_length=32),
            },
        ),
        responses={
            200: openapi.Schema(type=openapi.TYPE_OBJECT, properties={
                "method": openapi.Schema(type=openapi.TYPE_STRING, enum=["reverse"]),
                "whatsapp_url": openapi.Schema(type=openapi.TYPE_STRING, format=openapi.FORMAT_URI),
                "message": openapi.Schema(type=openapi.TYPE_STRING),
                "retry_after": openapi.Schema(type=openapi.TYPE_INTEGER),
            }),
            401: "Enrollment expired", 429: "Retry later", 503: "WhatsApp verification unavailable",
        },
    )
    def post(self, request):
        if not isinstance(request.data, dict):
            return _problem("invalid_request", "Gunakan objek JSON untuk meminta kode verifikasi.", 400)

        with transaction.atomic():
            proof, user = _locked_enrollment(request.data.get("phone_enrollment_token"))
            if proof is None:
                return _expired()

            now = timezone.now()
            if proof.last_sent_at:
                wait = _wait(proof.last_sent_at + timedelta(seconds=RESEND_SECONDS), now)
                if wait:
                    return _throttled(wait)
            if proof.send_window_started_at is None or proof.send_window_started_at + SEND_WINDOW <= now:
                proof.send_window_started_at, proof.send_count = now, 0
            if proof.send_count >= MAX_SENDS:
                return _throttled(_wait(proof.send_window_started_at + SEND_WINDOW, now))

            phone = canonical_phone_number(request.data.get("phone_number"))
            if phone is None:
                return _problem("invalid_phone", "Masukkan nomor HP Indonesia yang valid.", 400)
            if User.objects.filter(phone_number=phone).exclude(pk=user.pk).exists():
                return _phone_unavailable()

            chat_number = settings.SSO_REVERSE_WHATSAPP_NUMBER.strip().removeprefix("+")
            if not re.fullmatch(r"[1-9][0-9]{7,14}", chat_number):
                return _delivery_unavailable()

            if wait := reserve_otp_delivery("phone", phone, now):
                return _throttled(wait)

            otp = generate_otp()
            proof.pending_phone = phone
            proof.otp_digest = _otp_digest(proof, phone, otp)
            proof.otp_expires_at = min(now + OTP_LIFETIME, proof.expires_at)
            proof.attempts = 0
            proof.last_sent_at = now
            proof.send_count += 1
            proof.save(update_fields=(
                "pending_phone", "otp_digest", "otp_expires_at", "attempts",
                "last_sent_at", "send_window_started_at", "send_count",
            ))

        # Prepare the OTP outside database locks. n8n replies when the user starts the chat.
        try:
            send_otp_to_n8n(phone, otp, timeout=10)
        except (RequestException, ValueError):
            return _delivery_unavailable(RESEND_SECONDS)
        return Response({
            "method": "reverse",
            "whatsapp_url": f"https://wa.me/{chat_number}?text=OTP",
            "message": "Buka WhatsApp dan kirim pesan OTP dari nomor yang Anda masukkan.",
            "retry_after": RESEND_SECONDS,
        })


class PhoneEnrollmentVerifyView(PhoneEnrollmentView):
    @swagger_auto_schema(
        operation_description="Verify the WhatsApp code and add the phone number to the signed-in account.",
        security=[],
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            required=["phone_enrollment_token", "otp"],
            properties={
                "phone_enrollment_token": openapi.Schema(type=openapi.TYPE_STRING),
                "otp": openapi.Schema(type=openapi.TYPE_STRING, pattern="^[0-9]{6}$"),
            },
        ),
        responses={
            200: openapi.Schema(type=openapi.TYPE_OBJECT, properties={
                "access": openapi.Schema(type=openapi.TYPE_STRING),
                "refresh": openapi.Schema(type=openapi.TYPE_STRING),
            }),
            401: "Enrollment expired",
            429: "Code attempt limit exhausted",
        },
    )
    def post(self, request):
        if not isinstance(request.data, dict):
            return _problem("invalid_request", "Gunakan objek JSON untuk memverifikasi kode.", 400)
        with transaction.atomic():
            proof, user = _locked_enrollment(request.data.get("phone_enrollment_token"))
            if proof is None:
                return _expired()

            now = timezone.now()
            if not proof.otp_expires_at or proof.otp_expires_at <= now or not proof.otp_digest:
                return _problem("phone_otp_expired", "Kode verifikasi belum dikirim atau sudah kedaluwarsa.", 400)
            if proof.attempts >= MAX_GUESSES:
                # A new code can be requested as soon as resend limits allow.
                return _problem("phone_otp_attempts_exhausted", "Terlalu banyak percobaan. Minta kode baru.", 429)
            otp = request.data.get("otp")
            if (not isinstance(otp, str) or not OTP_PATTERN.fullmatch(otp)
                    or not constant_time_compare(proof.otp_digest, _otp_digest(proof, proof.pending_phone, otp))):
                proof.attempts += 1
                proof.save(update_fields=("attempts",))
                return _problem("invalid_phone_otp", "Kode verifikasi tidak valid.", 400)

            try:
                with transaction.atomic():
                    user.phone_number = proof.pending_phone
                    user.phone_verified = True
                    user.save(update_fields=("phone_number", "phone_verified"))
            except IntegrityError:
                return _phone_unavailable()

            proof.token_hash = None
            proof.pending_phone = ""
            proof.otp_digest = ""
            proof.otp_expires_at = None
            proof.save(update_fields=("token_hash", "pending_phone", "otp_digest", "otp_expires_at"))

            from .serializers import MyTokenObtainPairSerializer

            refresh = MyTokenObtainPairSerializer.get_token(user)
            return Response({"access": stamp_browser_auth(refresh.access_token, user), "refresh": str(refresh)})
