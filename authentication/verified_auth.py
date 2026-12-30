from rest_framework.exceptions import PermissionDenied
from rest_framework_simplejwt.authentication import JWTAuthentication

from .phone_policy import phone_verification_required


def require_verified_phone(user):
    if phone_verification_required(user):
        raise PermissionDenied({
            "error": "phone_verification_required",
            "detail": "Verify your WhatsApp number in Arna SSO to continue.",
        })


class PhoneVerifiedJWTAuthentication(JWTAuthentication):
    def get_user(self, validated_token):
        user = super().get_user(validated_token)
        require_verified_phone(user)
        return user
