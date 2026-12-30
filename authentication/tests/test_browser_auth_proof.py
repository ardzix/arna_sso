import hashlib
import json
from datetime import timedelta
from unittest.mock import patch

import pyotp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from fido2.cose import ES256
from fido2.server import Fido2Server
from fido2.utils import websafe_encode
from fido2.webauthn import AttestedCredentialData
from passkeys.models import UserPasskey
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

from authentication.browser_auth import remember_fingerprint
from authentication.models import User
from authentication.serializers import MyTokenObtainPairSerializer


class InteractiveBrowserProofTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user('proof@example.test', 'synthetic-password', is_active=True)
        self.client = APIClient()

    def assert_fresh(self, response):
        self.assertEqual(response.status_code, 200, response.data)
        claims = AccessToken(response.data['access'])
        self.assertEqual(claims['browser_auth_fingerprint'], remember_fingerprint(self.user))
        self.assertEqual(claims['browser_auth_generation'], 0)
        self.assertLess(abs(claims['browser_auth_at'] - timezone.now().timestamp()), 5)
        refresh = RefreshToken(response.data['refresh'])
        self.assertNotIn('browser_auth_at', refresh)
        self.assertNotIn('browser_auth_fingerprint', refresh)
        return response.data['refresh']

    def password_login(self):
        return self.client.post(reverse('login'), {'email': self.user.email, 'password': 'synthetic-password'}, format='json')

    def test_password_marks_access_only_and_refresh_cannot_recreate_interactive_evidence(self):
        refresh = self.assert_fresh(self.password_login())
        response = self.client.post(reverse('token_refresh'), {'refresh': refresh}, format='json')
        self.assertEqual(response.status_code, 200, response.data)
        self.assertNotIn('browser_auth_at', AccessToken(response.data['access']))
        self.assertNotIn('browser_auth_at', MyTokenObtainPairSerializer.access_for_user(self.user))

    def test_mfa_proof_exists_only_after_a_real_second_factor_succeeds(self):
        self.user.mfa_secret = pyotp.random_base32()
        self.user.mfa_enabled = True
        self.user.save(update_fields=['mfa_secret', 'mfa_enabled'])
        first = self.password_login()
        self.assertTrue(first.data['mfa_required'])
        self.assertNotIn('access', first.data)
        second = self.client.post(reverse('mfa_verify'), {'token': first.data['token'], 'mfa_token': pyotp.TOTP(self.user.mfa_secret).now()}, format='json')
        self.assert_fresh(second)

    @override_settings(SSO_GOOGLE_CLIENT_ID='synthetic-client')
    @patch('authentication.views.id_token.verify_oauth2_token')
    def test_verified_google_login_marks_only_its_completed_access(self, verify):
        verify.return_value = {'sub': 'synthetic-subject', 'email': self.user.email, 'email_verified': True, 'hd': 'example.test'}
        self.assert_fresh(self.client.post(reverse('google-login'), {'token': 'synthetic-google'}, format='json'))

    def test_consumed_whatsapp_otp_marks_completed_login_without_sending_any_message(self):
        self.user.phone_number = '6281234567000'
        self.user.otp = '123456'
        self.user.otp_expiration = timezone.now() + timedelta(minutes=2)
        self.user.save(update_fields=['phone_number', 'otp', 'otp_expiration'])
        self.assert_fresh(self.client.post(reverse('wa_verify_otp'), {'phone': self.user.phone_number, 'otp': '123456'}, format='json'))
        self.user.refresh_from_db()
        self.assertIsNone(self.user.otp)

    def test_passkey_signed_user_verification_is_required_before_issuing_browser_proof(self):
        private = ec.generate_private_key(ec.SECP256R1())
        credential_id = b'synthetic-credential-id'
        credential = AttestedCredentialData.create(b'\x00' * 16, credential_id, ES256.from_cryptography_key(private.public_key()))
        UserPasskey.objects.create(user=self.user, token=websafe_encode(credential), credential_id=websafe_encode(credential_id), name='Synthetic verified key', platform='test', enabled=True)
        server = Fido2Server({'id': 'sso.arnatech.id', 'name': 'Synthetic SSO'}, verify_origin=lambda origin: origin == 'https://sso.arnatech.id')
        with patch('authentication.passkeys_api_views.getServer', return_value=server):
            for verified, phone_required, expected in [(False, False, 400), (True, False, 200), (True, True, 200)]:
                begun = self.client.get('/api/auth/passkeys/login/begin/')
                self.assertEqual(begun.status_code, 200, begun.data)
                self.assertEqual(begun.json()['publicKey']['userVerification'], 'required')
                client_data = json.dumps({'type': 'webauthn.get', 'origin': 'https://sso.arnatech.id', 'challenge': begun.json()['publicKey']['challenge']}).encode()
                auth_data = hashlib.sha256(b'sso.arnatech.id').digest() + bytes([5 if verified else 1]) + (1).to_bytes(4, 'big')
                signature = private.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
                with override_settings(SSO_REQUIRE_VERIFIED_PHONE=phone_required):
                    result = self.client.post('/api/auth/passkeys/login/complete/', {
                        'id': websafe_encode(credential_id), 'rawId': websafe_encode(credential_id), 'type': 'public-key',
                        'response': {'clientDataJSON': websafe_encode(client_data), 'authenticatorData': websafe_encode(auth_data), 'signature': websafe_encode(signature)},
                    }, format='json')
                self.assertEqual(result.status_code, expected, result.data)
                if phone_required:
                    self.assertIs(result.data['phone_verification_required'], True)
                    self.assertNotIn('access', result.data)
                    self.assertNotIn('refresh', result.data)
                elif verified:
                    self.assert_fresh(result)
                else:
                    self.assertNotIn('access', result.data)
