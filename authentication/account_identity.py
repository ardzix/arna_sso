import re
from datetime import timedelta
from smtplib import SMTPException

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.mail import send_mail
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.http import HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.utils.decorators import method_decorator
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_http_methods
from requests import RequestException
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.authentication import JWTAuthentication

from audit_logging.models import AuditLog
from .libs.utils import generate_otp, send_otp_to_n8n
from .models import AccountIdentityChange, User
from .phone_enrollment import (
    MAX_GUESSES, MAX_SENDS, OTP_LIFETIME, OTP_PATTERN, RESEND_SECONDS, SEND_WINDOW, reserve_otp_delivery,
)
from .phone_policy import canonical_phone_number, has_verified_phone
from .remember_me import _locked_security_state, browser_session_valid, clear_browser_cookies, revoke_all_browsers, secret_hash
from .sso_views import _browser_store

SECURITY_WINDOW = timedelta(minutes=15)
PROFILE_URL = "https://account.arnatech.id/profile"


@method_decorator(never_cache, name="dispatch")
class AccountIdentityView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    def get(self, request):
        if (request.auth.get("principal_type", "user") != "user" or request.auth.get("type") == "pre_auth"
                or request.auth.get("device_id")):
            raise PermissionDenied("A human account is required.")
        user = request.user
        return Response({
            "email": user.email,
            "phone_number": user.phone_number or "",
            "phone_verified": has_verified_phone(user),
        })


def _recent(store, user, now):
    authenticated_at = store.get("identity_management_at")
    return (type(authenticated_at) is int
            and 0 <= now.timestamp() - authenticated_at < SECURITY_WINDOW.total_seconds()
            and browser_session_valid(store, user))


def _available(kind, destination, user):
    condition = {"email__iexact": destination} if kind == "email" else {"phone_number": destination}
    return not User.objects.exclude(pk=user.pk).filter(**condition).exists()


def _digest(browser_hash, kind, destination, code):
    return salted_hmac(
        "arna.sso.account-identity.otp.v1", f"{browser_hash}:{kind}:{destination}:{code}", algorithm="sha256",
    ).hexdigest()


def _mail(subject, message, destination):
    if send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [destination]) != 1:
        raise OSError("Email delivery was not accepted.")


def _notify_previous_email(previous_email):
    try:
        _mail("Email Arna SSO diubah",
              "Email masuk akun Arna SSO Anda telah diubah. Hubungi dukungan Arnatech jika Anda tidak meminta perubahan ini.",
              previous_email)
    except (SMTPException, OSError):
        # The identity has already changed. A notification failure cannot undo the committed update.
        return


def _pending(challenge, browser_hash, now):
    return bool(challenge and challenge.otp_digest and challenge.expires_at > now
                and constant_time_compare(challenge.browser_hash, browser_hash))


def _reverse_chat_url():
    number = settings.SSO_REVERSE_WHATSAPP_NUMBER.strip().removeprefix("+")
    if re.fullmatch(r"[1-9][0-9]{7,14}", number):
        return f"https://wa.me/{number}?text=OTP"
    return None


def _prepare(user, browser_hash, challenge, kind, submitted_value, now):
    if challenge and challenge.last_sent_at + timedelta(seconds=RESEND_SECONDS) > now:
        return None, "Tunggu satu menit sebelum meminta kode baru.", 429
    window_open = bool(challenge and challenge.window_started_at + SEND_WINDOW > now)
    if window_open and challenge.send_count >= MAX_SENDS:
        return None, "Terlalu banyak permintaan kode. Coba lagi beberapa menit lagi.", 429

    chat = None
    if kind == "email":
        destination = submitted_value.strip().lower()
        try:
            validate_email(destination)
        except ValidationError:
            return None, "Masukkan email yang valid.", 400
        if len(destination) > 254 or destination == user.email.lower():
            return None, "Masukkan email baru.", 400
    elif kind == "phone":
        destination = canonical_phone_number(submitted_value)
        if not destination or (has_verified_phone(user) and destination == user.phone_number):
            return None, "Masukkan nomor WhatsApp Indonesia yang baru.", 400
        chat = _reverse_chat_url()
        if not chat:
            return None, "Verifikasi WhatsApp sedang tidak tersedia.", 503
    else:
        return None, "Pilih email atau nomor WhatsApp.", 400

    if not _available(kind, destination, user):
        return None, "Alamat atau nomor tersebut tidak dapat digunakan.", 409
    if reserve_otp_delivery(kind, destination, now):
        return None, "Terlalu banyak permintaan kode. Coba lagi beberapa menit lagi.", 429
    code = generate_otp()
    AccountIdentityChange.objects.update_or_create(user=user, defaults={
        "kind": kind,
        "destination": destination,
        "browser_hash": browser_hash,
        "otp_digest": _digest(browser_hash, kind, destination, code),
        "expires_at": now + OTP_LIFETIME,
        "last_sent_at": now,
        "window_started_at": challenge.window_started_at if window_open else now,
        "send_count": challenge.send_count + 1 if window_open else 1,
        "attempts": 0,
    })
    return (kind, destination, code, chat), "", 200


def _confirm(user, browser_hash, challenge, code, now):
    if not _pending(challenge, browser_hash, now):
        return "Kode sudah tidak berlaku. Minta kode baru.", 400
    if challenge.attempts >= MAX_GUESSES:
        return "Terlalu banyak percobaan. Minta kode baru.", 429
    if (not OTP_PATTERN.fullmatch(code)
            or not constant_time_compare(challenge.otp_digest, _digest(browser_hash, challenge.kind, challenge.destination, code))):
        challenge.attempts += 1
        challenge.save(update_fields=["attempts"])
        return "Kode verifikasi salah.", 400
    if not _available(challenge.kind, challenge.destination, user):
        return "Alamat atau nomor tersebut tidak dapat digunakan.", 409

    previous_email = user.email
    try:
        with transaction.atomic():
            user.otp = None
            user.otp_expiration = None
            user.last_otp_sent = None
            user.pending_phone = None
            cleared_fields = ["otp", "otp_expiration", "last_otp_sent", "pending_phone"]
            if challenge.kind == "email":
                user.email = challenge.destination
                user.save(update_fields=["email", *cleared_fields])
            else:
                user.phone_number, user.phone_verified = challenge.destination, True
                user.save(update_fields=["phone_number", "phone_verified", *cleared_fields])
    except IntegrityError:
        return "Alamat atau nomor tersebut tidak dapat digunakan.", 409

    # Keep the request counters even when the single-use code is consumed.
    challenge.otp_digest = ""
    challenge.destination = ""
    challenge.save(update_fields=["otp_digest", "destination"])
    AuditLog.objects.create(user=user, action=f"account_{challenge.kind}_changed", metadata={})
    revoke_all_browsers(user)
    if challenge.kind == "email":
        transaction.on_commit(lambda: _notify_previous_email(previous_email))
    return "", 200


def _render(request, *, status=200, **context):
    response = render(request, "account_security.html", {"profile_url": PROFILE_URL, **context}, status=status)
    response["Referrer-Policy"] = "no-referrer"
    return response


def _reauthenticate():
    return HttpResponseRedirect(reverse("sso_login_page") + "?manage=identity")


def _render_account(request, user, browser_hash, challenge, now, *, error="", status=200):
    pending = challenge.kind if _pending(challenge, browser_hash, now) else None
    return _render(request, status=status, account=user, verified_phone=has_verified_phone(user),
                   error=error, pending=pending, chat=_reverse_chat_url() if pending == "phone" else None)


@never_cache
@csrf_protect
@require_http_methods(["GET", "POST"])
def account_security_page(request):
    store = _browser_store(request)
    user = User.objects.filter(pk=store.get("browser_user"), is_active=True).first()
    now = timezone.now()
    if not user or not _recent(store, user, now):
        return _reauthenticate()

    browser_hash = secret_hash(store.session_key)
    if request.method == "GET":
        challenge = AccountIdentityChange.objects.filter(user=user).first()
        return _render_account(request, user, browser_hash, challenge, now)

    action = request.POST.get("action")
    with transaction.atomic():
        _locked_security_state(user)
        user = User.objects.select_for_update().filter(pk=user.pk, is_active=True).first()
        now = timezone.now()
        if not user or not _recent(_browser_store(request), user, now):
            return _reauthenticate()
        challenge = AccountIdentityChange.objects.filter(user=user).first()
        if action == "confirm":
            error, status = _confirm(user, browser_hash, challenge, request.POST.get("otp", "").strip(), now)
            if not error:
                response = _render(request, complete=True)
                clear_browser_cookies(response)
                return response
        elif action == "request":
            delivery, error, status = _prepare(user, browser_hash, challenge, request.POST.get("kind"),
                                               request.POST.get("destination", ""), now)
        else:
            return _render(request, status=400, account=user, verified_phone=has_verified_phone(user),
                           error="Permintaan tidak dikenal.")

    if action == "confirm":
        if status == 409:
            user.refresh_from_db()
    elif delivery:
        kind, destination, code, chat = delivery
        try:
            if kind == "email":
                _mail("Kode perubahan email Arna SSO",
                      f"Kode untuk mengubah email masuk Arna SSO Anda adalah {code}. Kode berlaku 10 menit.", destination)
            else:
                send_otp_to_n8n(destination, code, timeout=10)
        except (SMTPException, OSError, RequestException, ValueError):
            AccountIdentityChange.objects.filter(user=user, otp_digest=_digest(browser_hash, kind, destination, code)).update(otp_digest="")
            return _render(request, status=503, account=user, verified_phone=has_verified_phone(user),
                           error="Kode belum bisa dikirim. Tunggu sebentar lalu coba lagi.")
        return _render(request, account=user, verified_phone=has_verified_phone(user), pending=kind, chat=chat)
    return _render_account(request, user, browser_hash, challenge, now, status=status, error=error)
