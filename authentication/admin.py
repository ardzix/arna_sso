import secrets

from django import forms
from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.debug import sensitive_variables
from .models import (
    User,
    CorsAllowedOrigin,
    ServiceAccount,
    SSOAllowedRedirectURI,
    SSOAuthorizationCode,
    DeviceAuthorizationGrant,
    DeviceRefreshCredential,
    DeviceRegistration,
)

@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display = (
        'id', 'email', 'phone_number', 'phone_verified', 'is_active', 
        'is_staff', 'mfa_enabled', 'date_joined'
    )
    list_filter = (
        'is_active', 'is_staff', 'mfa_enabled', 'phone_verified', 'date_joined'
    )
    search_fields = ('email', 'id', 'phone_number', 'pending_phone')
    ordering = ('-date_joined',)
    readonly_fields = ('id', 'date_joined', 'last_otp_sent', 'otp_expiration')
    list_editable = ('is_active', 'is_staff')
    
    fieldsets = (
        (None, {
            'fields': ('id', 'email', 'password', 'is_active', 'is_staff', 'date_joined')
        }),
        ('WhatsApp/Phone', {
            'fields': ('phone_number', 'phone_verified', 'pending_phone'),
            'description': 'WhatsApp OTP authentication fields'
        }),
        ('MFA & OTP', {
            'fields': ('mfa_enabled', 'mfa_secret', 'otp', 'otp_expiration', 'last_otp_sent')
        }),
        ('Profile', {
            'fields': ('profile_data',)
        }),
        ('Permissions', {
            'fields': ('groups', 'user_permissions')
        }),
    )
    
    add_fieldsets = (
        (None, {
            'classes': ('wide',),
            'fields': ('email', 'password1', 'password2', 'is_active', 'is_staff', 'mfa_enabled'),
        }),
    )


@admin.register(CorsAllowedOrigin)
class CorsAllowedOriginAdmin(admin.ModelAdmin):
    list_display = ("origin", "is_active", "updated_at")
    list_filter = ("is_active", "updated_at")
    search_fields = ("origin", "notes")
    readonly_fields = ("created_at", "updated_at")
    fields = ("origin", "is_active", "notes", "created_at", "updated_at")


@admin.register(SSOAllowedRedirectURI)
class SSOAllowedRedirectURIAdmin(admin.ModelAdmin):
    list_display = ("client_id", "redirect_uri", "is_active", "updated_at")
    list_filter = ("client_id", "is_active", "updated_at")
    search_fields = ("client_id", "redirect_uri", "notes")
    readonly_fields = ("created_at", "updated_at")
    fields = (
        "client_id",
        "redirect_uri",
        "is_active",
        "notes",
        "created_at",
        "updated_at",
    )


class ServiceAccountAdminForm(forms.ModelForm):
    @staticmethod
    def _validate_string_list(values):
        if values is None:
            return []
        if not isinstance(values, list) or any(
            not isinstance(value, str) or not value or value != value.strip()
            for value in values
        ):
            raise forms.ValidationError('Enter a JSON array of non-empty strings.')
        return values

    def clean_audiences(self):
        values = self._validate_string_list(self.cleaned_data['audiences'])
        if self.instance._state.adding and not values:
            raise forms.ValidationError('Add at least one audience, for example ["storage"].')
        return values

    def clean_scopes(self):
        return self._validate_string_list(self.cleaned_data['scopes'])


@admin.register(ServiceAccount)
class ServiceAccountAdmin(admin.ModelAdmin):
    form = ServiceAccountAdminForm
    list_display = ("name", "client_id", "organization_id", "tenant_id", "is_active", "updated_at")
    list_filter = ("is_active",)
    search_fields = ("name", "client_id", "organization_id", "tenant_id")
    readonly_fields = ("id", "created_at", "updated_at")
    exclude = ("client_secret_hash",)

    def formfield_for_dbfield(self, db_field, request, **kwargs):
        if db_field.name == "audiences":
            kwargs["help_text"] = 'JSON array of API audiences, for example ["storage"].'
        elif db_field.name == "scopes":
            kwargs["help_text"] = 'JSON array of scopes, for example ["storage.event_media.upload"].'
        return super().formfield_for_dbfield(db_field, request, **kwargs)

    @sensitive_variables("raw_secret")
    def save_model(self, request, obj, form, change):
        if not change:
            raw_secret = secrets.token_urlsafe(48)
            obj.set_client_secret(raw_secret)
            request._new_service_account_secret = raw_secret
        super().save_model(request, obj, form, change)

    def response_add(self, request, obj, post_url_continue=None):
        response = TemplateResponse(request, "admin/authentication/serviceaccount/created.html", {
            **self.admin_site.each_context(request),
            "title": "Service account created",
            "client_id": obj.client_id,
            "service_id": obj.pk,
            "client_secret": request._new_service_account_secret,
            "account_list_url": reverse("admin:authentication_serviceaccount_changelist",
                                        current_app=self.admin_site.name),
            "add_account_url": reverse("admin:authentication_serviceaccount_add",
                                       current_app=self.admin_site.name),
        })
        response["Cache-Control"] = "private, no-store"
        return response


@admin.register(SSOAuthorizationCode)
class SSOAuthorizationCodeAdmin(admin.ModelAdmin):
    list_display = ("client_id", "user", "redirect_uri", "expires_at", "used_at")
    list_filter = ("client_id", "expires_at", "used_at")
    search_fields = ("client_id", "redirect_uri", "user__email")
    readonly_fields = (
        "id",
        "code_hash",
        "user",
        "client_id",
        "redirect_uri",
        "code_challenge",
        "code_challenge_method",
        "created_at",
        "expires_at",
        "used_at",
    )


@admin.register(DeviceRegistration)
class DeviceRegistrationAdmin(admin.ModelAdmin):
    list_display = ("display_name", "client_id", "organization", "tenant_id", "audience", "is_active", "last_seen_at")
    list_filter = ("is_active", "audience")
    search_fields = ("display_name", "client_id", "tenant_id")
    readonly_fields = tuple(field.name for field in DeviceRegistration._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(DeviceAuthorizationGrant)
class DeviceAuthorizationGrantAdmin(admin.ModelAdmin):
    list_display = ("client_id", "device_name", "tenant_id", "expires_at", "approved_at", "consumed_at", "denied_at")
    search_fields = ("client_id", "device_name", "tenant_id")
    readonly_fields = tuple(field.name for field in DeviceAuthorizationGrant._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(DeviceRefreshCredential)
class DeviceRefreshCredentialAdmin(admin.ModelAdmin):
    list_display = ("registration", "expires_at", "used_at", "revoked_at")
    readonly_fields = tuple(field.name for field in DeviceRefreshCredential._meta.fields)

    def has_add_permission(self, request):
        return False
