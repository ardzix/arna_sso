"""Synthetic browser credentials and isolated DB only; never real account sessions."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from unittest import skipUnless
from urllib.parse import parse_qs, urlsplit

from django.contrib.sessions.backends.db import SessionStore
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.db import close_old_connections, connection, transaction
from django.test import Client, TestCase, TransactionTestCase
from django.utils import timezone
from django.utils.crypto import salted_hmac
from rest_framework_simplejwt.tokens import AccessToken
from rest_framework.exceptions import PermissionDenied

from authentication.browser_auth import stamp_browser_auth
from authentication.models import (
    RememberBrowserBinding, RememberBrowserCredential, RememberBrowserFamily,
    RememberLoginProofUse, SSOAllowedRedirectURI, SSOAppSession, SSOAuthorizationCode, User,
)
from authentication.remember_me import (
    BROWSER_COOKIE, BROWSER_SECONDS, REMEMBER_COOKIE, REMEMBER_IDLE_SECONDS,
    REMEMBER_SECONDS, get_browser_generation, secret_hash,
    consume_interactive_proof,
    revoke_all_browsers, revoke_browser,
)
from authentication.serializers import MyTokenObtainPairSerializer
from authentication.sso_views import ACCOUNT_HOME, _challenge_from_verifier


class BrowserFixture:
    def make_browser(self):
        browser = Client(enforce_csrf_checks=True)
        browser.get('/login/')
        return browser

    def access(self, stamped=True):
        token = MyTokenObtainPairSerializer.get_token(self.user).access_token
        return stamp_browser_auth(token, self.user) if stamped else str(token)

    def complete(self, browser=None, remember=True, token=None, extra=None):
        browser = browser or self.browser
        if 'csrftoken' not in browser.cookies:
            browser.get('/login/')
        return browser.post('/login/session/', {'remember_me': remember, **(extra or {})},
                            content_type='application/json', HTTP_AUTHORIZATION='Bearer ' + (token or self.access()),
                            HTTP_X_CSRFTOKEN=browser.cookies['csrftoken'].value, HTTP_ORIGIN='https://sso.arnatech.id')

    def expire_central(self, browser=None):
        browser = browser or self.browser
        key = browser.cookies[BROWSER_COOKIE].value
        Session.objects.filter(session_key=key).update(expire_date=timezone.now() - timedelta(seconds=1))
        return key

    def logout(self, browser=None, all_devices=False):
        browser = browser or self.browser
        return browser.post('/login/logout/', {'csrfmiddlewaretoken': browser.cookies['csrftoken'].value,
                                               **({'all': 'true'} if all_devices else {})},
                            HTTP_ORIGIN='https://sso.arnatech.id')

    def app_session(self, browser=None):
        browser = browser or self.browser
        params = {'client_id': 'arna-account', 'redirect_uri': 'https://account.arnatech.id/api/auth/callback',
                  'state': 'synthetic-state', 'code_challenge': _challenge_from_verifier('v' * 64, 'S256'),
                  'code_challenge_method': 'S256'}
        SSOAllowedRedirectURI.objects.get_or_create(client_id=params['client_id'], redirect_uri=params['redirect_uri'])
        result = browser.get('/login/', params)
        self.assertEqual(result.status_code, 302)
        code = parse_qs(urlsplit(result['Location']).query)['code'][0]
        response = Client().post('/api/auth/sso/app-session/', {
            'grant_type': 'authorization_code', 'client_id': params['client_id'], 'redirect_uri': params['redirect_uri'],
            'code': code, 'code_verifier': 'v' * 64,
        }, content_type='application/json')
        self.assertEqual(response.status_code, 201)
        return response.json()['session']

    def resolve(self, raw):
        return Client().post('/api/auth/sso/app-session/resolve/', {'client_id': 'arna-account'},
                             content_type='application/json', HTTP_AUTHORIZATION='Bearer ' + raw)


class RememberBrowserTests(BrowserFixture, TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user('remember@example.test', 'synthetic-password', is_active=True)
        self.browser = self.make_browser()

    def test_unchecked_is_an_eight_hour_server_session_without_persistent_cookies(self):
        response = self.complete(remember=False)
        self.assertEqual(response.status_code, 200)
        cookie = response.cookies[BROWSER_COOKIE]
        self.assertEqual(cookie['max-age'], '')
        self.assertEqual(cookie['expires'], '')
        self.assertTrue(cookie['secure'] and cookie['httponly'])
        self.assertEqual(cookie['samesite'], 'Lax')
        self.assertEqual(cookie['domain'], '')
        session = Session.objects.get(pk=cookie.value)
        self.assertLessEqual((session.expire_date - timezone.now()).total_seconds(), BROWSER_SECONDS)
        self.assertFalse(RememberBrowserFamily.objects.exists())
        self.assertEqual(response.cookies[REMEMBER_COOKIE]['max-age'], 0)

    def test_remember_cookie_is_opaque_hash_only_and_never_returned_as_json(self):
        response = self.complete()
        self.assertEqual(response.status_code, 200)
        cookie = response.cookies[REMEMBER_COOKIE]
        self.assertEqual(len(cookie.value), 64)
        self.assertNotIn('.', cookie.value)
        self.assertTrue(cookie['secure'] and cookie['httponly'])
        self.assertEqual(cookie['samesite'], 'Lax')
        self.assertEqual(cookie['domain'], '')
        self.assertTrue(REMEMBER_SECONDS - 2 <= int(cookie['max-age']) <= REMEMBER_SECONDS)
        row = RememberBrowserCredential.objects.get()
        self.assertNotEqual(row.pk, cookie.value)
        self.assertEqual(row.pk, secret_hash(cookie.value))
        self.assertEqual(response.json(), {'redirect_url': ACCOUNT_HOME})
        self.assertEqual(RememberLoginProofUse.objects.count(), 1)

    def test_generic_bff_and_unstamped_access_tokens_cannot_bootstrap_either_mode(self):
        for remember in (False, True):
            self.assertEqual(self.complete(remember=remember, token=self.access(stamped=False)).status_code, 403)
        self.assertFalse(RememberBrowserFamily.objects.exists())
        self.assertFalse(RememberLoginProofUse.objects.exists())

    def test_completed_interactive_proof_is_one_use_for_normal_and_remembered_login(self):
        for remember in (False, True):
            token = self.access()
            self.assertEqual(self.complete(remember=remember, token=token).status_code, 200)
            self.assertEqual(self.complete(remember=remember, token=token).status_code, 403)

    def test_stale_future_or_malformed_interactive_claims_are_rejected(self):
        for field, value in [('browser_auth_at', int(timezone.now().timestamp()) - 301),
                             ('browser_auth_at', int(timezone.now().timestamp()) + 10),
                             ('browser_auth_at', True), ('browser_auth_generation', True),
                             ('browser_auth_fingerprint', 'wrong')]:
            token = AccessToken(self.access())
            token[field] = value
            self.assertEqual(self.complete(token=str(token)).status_code, 403)
        self.assertEqual(RememberLoginProofUse.objects.count(), 0)

    def test_invalid_boolean_or_pkce_does_not_consume_valid_interactive_proof(self):
        token = self.access()
        for value in ('false', 'true', None, 1, 0, [], {}):
            self.assertEqual(self.complete(remember=value, token=token).status_code, 400)
        self.assertEqual(self.complete(token=token, extra={'client_id': 'incomplete'}).status_code, 400)
        self.assertEqual(RememberLoginProofUse.objects.count(), 0)
        self.assertEqual(self.complete(token=token).status_code, 200)

    def test_stale_middleware_account_cannot_stamp_current_security_state(self):
        token = AccessToken(self.access())
        stale_user = User.objects.get(pk=self.user.pk)
        User.objects.filter(pk=self.user.pk).update(mfa_enabled=True)
        with self.assertRaises(PermissionDenied):
            with transaction.atomic():
                consume_interactive_proof(stale_user, token)
        self.assertFalse(RememberLoginProofUse.objects.exists())

    def test_restoration_rotates_both_credentials_and_retains_original_absolute_expiry(self):
        self.complete()
        old_secret = self.browser.cookies[REMEMBER_COOKIE].value
        old_key = self.expire_central()
        deadline = RememberBrowserFamily.objects.get().expires_at
        response = self.browser.get('/login/')
        self.assertRedirects(response, ACCOUNT_HOME, fetch_redirect_response=False)
        self.assertNotEqual(response.cookies[BROWSER_COOKIE].value, old_key)
        self.assertNotEqual(response.cookies[REMEMBER_COOKIE].value, old_secret)
        self.assertEqual(response.cookies[BROWSER_COOKIE]['max-age'], '')
        self.assertIsNotNone(RememberBrowserCredential.objects.get(pk=secret_hash(old_secret)).consumed_at)
        self.assertEqual(RememberBrowserFamily.objects.get().expires_at, deadline)
        self.assertEqual(RememberBrowserCredential.objects.filter(consumed_at__isnull=True).count(), 1)
        self.assertFalse(Session.objects.filter(pk=old_key).exists())

    def test_restore_before_pkce_authorization_binds_the_new_central_key(self):
        self.complete()
        old_key = self.expire_central()
        credential = self.app_session()
        app = SSOAppSession.objects.get(pk=secret_hash(credential))
        self.assertNotEqual(app.browser_session_key, old_key)
        self.assertEqual(app.browser_session_key, self.browser.cookies[BROWSER_COOKIE].value)
        self.assertEqual(self.resolve(credential).status_code, 200)

    def test_malformed_authorization_does_not_restore_or_rotate(self):
        self.complete()
        self.expire_central()
        before = RememberBrowserCredential.objects.count()
        response = self.browser.get('/login/', {'client_id': 'incomplete'})
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(BROWSER_COOKIE, response.cookies)
        self.assertNotIn(REMEMBER_COOKIE, response.cookies)
        self.assertEqual(RememberBrowserCredential.objects.count(), before)

    def test_registered_plain_pkce_leaves_remembered_and_app_records_untouched(self):
        self.complete()
        app = self.app_session()
        old_key = self.expire_central()
        params = {'client_id': 'arna-account', 'redirect_uri': 'https://account.arnatech.id/api/auth/callback',
                  'state': 'synthetic', 'code_challenge': 'v' * 64, 'code_challenge_method': 'plain'}
        response = self.browser.get('/login/', params)
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(BROWSER_COOKIE, response.cookies)
        self.assertNotIn(REMEMBER_COOKIE, response.cookies)
        self.assertFalse(RememberBrowserCredential.objects.filter(consumed_at__isnull=False).exists())
        self.assertIsNone(RememberBrowserFamily.objects.get().revoked_at)
        self.assertIsNone(SSOAppSession.objects.get(pk=secret_hash(app)).revoked_at)
        self.assertTrue(Session.objects.filter(pk=old_key).exists())
        token = self.access()
        count = RememberLoginProofUse.objects.count()
        self.assertEqual(self.complete(token=token, extra=params).status_code, 400)
        self.assertEqual(RememberLoginProofUse.objects.count(), count)

    def test_consumed_token_grace_never_authenticates_or_overwrites_the_new_cookie(self):
        self.complete()
        old_secret = self.browser.cookies[REMEMBER_COOKIE].value
        self.expire_central()
        self.browser.get('/login/')
        replay = self.make_browser()
        replay.cookies[REMEMBER_COOKIE] = old_secret
        response = replay.get('/login/')
        self.assertEqual(response.status_code, 409)
        self.assertNotIn(BROWSER_COOKIE, response.cookies)
        self.assertNotIn(REMEMBER_COOKIE, response.cookies)
        self.assertIsNone(RememberBrowserFamily.objects.get().revoked_at)
        self.assertRedirects(self.browser.get('/login/'), ACCOUNT_HOME, fetch_redirect_response=False)

    def test_replay_after_grace_revokes_current_and_app_sessions(self):
        self.complete()
        old_secret = self.browser.cookies[REMEMBER_COOKIE].value
        self.expire_central()
        app = self.app_session()
        RememberBrowserCredential.objects.filter(pk=secret_hash(old_secret)).update(consumed_at=timezone.now() - timedelta(seconds=11))
        replay = self.make_browser()
        replay.cookies[REMEMBER_COOKIE] = old_secret
        self.assertContains(replay.get('/login/'), 'id="passwordForm"')
        self.assertIsNotNone(RememberBrowserFamily.objects.get().revoked_at)
        self.assertEqual(self.resolve(app).status_code, 401)
        self.assertContains(self.browser.get('/login/'), 'id="passwordForm"')

    def test_absolute_expiry_or_idle_expiry_blocks_even_an_active_central_session(self):
        for field, value in [('expires_at', timezone.now() - timedelta(seconds=1)),
                             ('last_used_at', timezone.now() - timedelta(seconds=REMEMBER_IDLE_SECONDS + 1))]:
            self.complete()
            family = RememberBrowserFamily.objects.latest('created_at')
            RememberBrowserFamily.objects.filter(pk=family.pk).update(**{field: value})
            response = self.browser.get('/login/')
            self.assertContains(response, 'id="passwordForm"')
            family.refresh_from_db()
            self.assertIsNotNone(family.revoked_at)

    def test_restored_session_cannot_outlive_remaining_absolute_lifetime(self):
        self.complete()
        self.expire_central()
        deadline = timezone.now() + timedelta(minutes=2)
        RememberBrowserFamily.objects.update(expires_at=deadline)
        self.browser.get('/login/')
        session = Session.objects.get(pk=self.browser.cookies[BROWSER_COOKIE].value)
        self.assertLessEqual(session.expire_date, deadline)

    def test_password_factor_flag_secret_and_disabled_account_prevent_restore(self):
        for change in ('password', 'mfa_enabled', 'mfa_secret', 'is_active'):
            self.user.refresh_from_db()
            self.user.is_active = True
            self.user.save(update_fields=['is_active'])
            self.complete()
            self.expire_central()
            if change == 'password':
                self.user.set_password('another-password')
            elif change == 'mfa_enabled':
                self.user.mfa_enabled = not self.user.mfa_enabled
            elif change == 'mfa_secret':
                self.user.mfa_secret = 'JBSWY3DPEHPK3PXP'
            else:
                self.user.is_active = False
            self.user.save(update_fields=[change])
            self.assertContains(self.browser.get('/login/'), 'id="passwordForm"')
            self.assertIsNotNone(RememberBrowserFamily.objects.latest('created_at').revoked_at)

    def test_unchecked_fresh_login_revokes_prior_persistence_and_clears_remember_cookie(self):
        self.complete()
        old = self.browser.cookies[REMEMBER_COOKIE].value
        family = RememberBrowserFamily.objects.get()
        response = self.complete(remember=False)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.cookies[REMEMBER_COOKIE]['max-age'], 0)
        family.refresh_from_db()
        self.assertIsNotNone(family.revoked_at)
        self.expire_central()
        self.browser.cookies[REMEMBER_COOKIE] = old
        self.assertContains(self.browser.get('/login/'), 'id="passwordForm"')

    def test_browser_logout_revokes_family_even_if_central_session_already_expired(self):
        self.complete()
        old_secret = self.browser.cookies[REMEMBER_COOKIE].value
        old_key = self.expire_central()
        response = self.logout()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.cookies[REMEMBER_COOKIE]['max-age'], 0)
        self.assertEqual(response.cookies[BROWSER_COOKIE]['max-age'], 0)
        self.assertTrue(RememberBrowserBinding.objects.filter(pk=old_key).exists())
        self.browser.cookies[REMEMBER_COOKIE] = old_secret
        self.assertContains(self.browser.get('/login/'), 'id="passwordForm"')

    def test_app_all_logout_can_revoke_remember_family_with_expired_app_credential(self):
        self.complete()
        app = self.app_session()
        self.expire_central()
        SSOAppSession.objects.filter(pk=secret_hash(app)).update(expires_at=timezone.now() - timedelta(seconds=1))
        response = Client().post('/api/auth/sso/app-session/revoke/', {'client_id': 'arna-account', 'all': True},
                                 content_type='application/json', HTTP_AUTHORIZATION='Bearer ' + app)
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(RememberBrowserFamily.objects.get().revoked_at)
        self.assertContains(self.browser.get('/login/'), 'id="passwordForm"')

    def test_single_browser_logout_does_not_revoke_another_device(self):
        self.complete()
        another = self.make_browser()
        self.complete(browser=another)
        self.logout()
        self.assertRedirects(another.get('/login/'), ACCOUNT_HOME, fetch_redirect_response=False)
        self.assertEqual(RememberBrowserFamily.objects.filter(revoked_at__isnull=True).count(), 1)

    def test_all_devices_logout_invalidates_normal_remembered_and_unused_old_proofs(self):
        self.complete()
        another = self.make_browser()
        self.complete(browser=another, remember=False)
        unused = self.access()
        app = self.app_session(another)
        self.assertEqual(self.logout(all_devices=True).status_code, 302)
        self.assertGreater(get_browser_generation(self.user.pk), 0)
        self.assertEqual(self.resolve(app).status_code, 401)
        self.assertContains(another.get('/login/'), 'id="passwordForm"')
        self.assertEqual(self.complete(token=unused, remember=False).status_code, 403)
        self.assertEqual(self.complete(token=unused, remember=True).status_code, 403)
        self.assertEqual(self.complete().status_code, 200)

    def test_all_devices_logout_rejects_anonymous_foreign_origin_and_bad_booleans(self):
        self.complete()
        csrf = self.browser.cookies['csrftoken'].value
        for value in ('invalid', 1, 0, None):
            response = self.browser.post('/login/logout/', {'all': value}, content_type='application/json',
                                         HTTP_X_CSRFTOKEN=csrf, HTTP_ORIGIN='https://sso.arnatech.id')
            self.assertEqual(response.status_code, 400)
        response = self.browser.post('/login/logout/', {'all': True}, content_type='application/json',
                                     HTTP_X_CSRFTOKEN=csrf, HTTP_ORIGIN='https://foreign.example')
        self.assertEqual(response.status_code, 403)
        anonymous = self.make_browser()
        self.assertEqual(self.logout(anonymous, all_devices=True).status_code, 403)
        self.assertIsNone(RememberBrowserFamily.objects.get().revoked_at)

    def test_logout_non_object_json_is_validation_error_without_revocation(self):
        self.complete()
        for body in ('[]', 'null', '"text"', '1'):
            response = self.browser.post('/login/logout/', body, content_type='application/json',
                                         HTTP_X_CSRFTOKEN=self.browser.cookies['csrftoken'].value,
                                         HTTP_ORIGIN='https://sso.arnatech.id')
            self.assertEqual(response.status_code, 400)
        self.assertIsNone(RememberBrowserFamily.objects.get().revoked_at)

    def test_legacy_sessions_survive_rollout_but_not_logout_all_generation(self):
        legacy = SessionStore()
        legacy['browser_user'] = str(self.user.pk)
        legacy['auth_fingerprint'] = salted_hmac('arna.sso.browser.v1', self.user.get_session_auth_hash()).hexdigest()
        legacy.set_expiry(BROWSER_SECONDS)
        legacy.create()
        old_browser = self.make_browser()
        old_browser.cookies[BROWSER_COOKIE] = legacy.session_key
        self.assertRedirects(old_browser.get('/login/'), ACCOUNT_HOME, fetch_redirect_response=False)
        self.complete()
        self.logout(all_devices=True)
        self.assertContains(old_browser.get('/login/'), 'id="passwordForm"')

    def test_forged_or_unknown_credential_is_anonymous_without_overwriting_cookies(self):
        for raw in ('not-a-credential', 'A' * 64):
            self.browser.cookies[REMEMBER_COOKIE] = raw
            response = self.browser.get('/login/')
            self.assertContains(response, 'id="passwordForm"')
            self.assertNotIn(BROWSER_COOKIE, response.cookies)
            self.assertNotIn(REMEMBER_COOKIE, response.cookies)

    def test_deleting_a_family_cannot_downgrade_an_existing_session_to_ordinary(self):
        self.complete()
        app = self.app_session()
        RememberBrowserFamily.objects.all().delete()
        self.assertEqual(self.resolve(app).status_code, 401)
        self.assertContains(self.browser.get('/login/'), 'id="passwordForm"')

    def test_iam_is_recomputed_for_restored_browser_app_resolutions(self):
        from iam.models import Permission, UserPermission
        from organization.models import Organization, OrganizationMember
        owner = User.objects.create_user('owner@example.test', 'synthetic', is_active=True)
        org = Organization.objects.create(name='Synthetic remembered org', owner=owner, package_type='Basic')
        member = OrganizationMember.objects.create(user=self.user, organization=org)
        permission = Permission.objects.create(organization=org, name='crm.read')
        direct = UserPermission.objects.create(organization_member=member)
        direct.permissions.add(permission)
        self.complete()
        self.expire_central()
        app = self.app_session()
        first = self.resolve(app)
        self.assertEqual(first.status_code, 200)
        self.assertIn('crm.read', first.json()['profile']['permissions'])
        direct.permissions.clear()
        second = self.resolve(app)
        self.assertEqual(second.status_code, 200)
        self.assertNotIn('crm.read', second.json()['profile']['permissions'])


@skipUnless(connection.vendor == 'postgresql', 'Real row-lock race requires isolated PostgreSQL')
class RememberRestoreConcurrencyTests(BrowserFixture, TransactionTestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user('race@example.test', 'synthetic', is_active=True)
        self.browser = self.make_browser()

    def test_parallel_tabs_have_one_winner_and_no_authenticated_replay(self):
        self.assertEqual(self.complete().status_code, 200)
        raw = self.browser.cookies[REMEMBER_COOKIE].value
        self.expire_central()
        barrier = Barrier(2)

        def restore():
            close_old_connections()
            try:
                browser = Client()
                browser.cookies[REMEMBER_COOKIE] = raw
                barrier.wait(timeout=10)
                response = browser.get('/login/')
                return response.status_code, BROWSER_COOKIE in response.cookies, REMEMBER_COOKIE in response.cookies
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: restore(), range(2)))
        self.assertEqual(sorted(results), [(302, True, True), (409, False, False)])
        self.assertEqual(RememberBrowserCredential.objects.filter(consumed_at__isnull=True).count(), 1)
        self.assertIsNone(RememberBrowserFamily.objects.get().revoked_at)

    def test_parallel_submissions_consume_one_interactive_proof(self):
        token = self.access()
        browsers = [self.make_browser(), self.make_browser()]
        barrier = Barrier(2)

        def submit(browser):
            close_old_connections()
            try:
                barrier.wait(timeout=10)
                return self.complete(browser=browser, token=token).status_code
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(submit, browsers))
        self.assertEqual(sorted(results), [200, 403])
        self.assertEqual(RememberLoginProofUse.objects.count(), 1)
        self.assertEqual(RememberBrowserFamily.objects.count(), 1)

    def test_restore_racing_current_browser_or_all_device_revoke_cannot_leave_valid_credentials(self):
        for all_devices in (False, True):
            with self.subTest(all_devices=all_devices):
                # Each iteration uses a new genuinely completed login.
                self.assertEqual(self.complete().status_code, 200)
                raw = self.browser.cookies[REMEMBER_COOKIE].value
                key = self.expire_central()
                barrier = Barrier(2)

                def restore():
                    close_old_connections()
                    try:
                        client = Client()
                        client.cookies[REMEMBER_COOKIE] = raw
                        barrier.wait(timeout=10)
                        return client.get('/login/')
                    finally:
                        close_old_connections()

                def revoke():
                    close_old_connections()
                    try:
                        barrier.wait(timeout=10)
                        if all_devices:
                            revoke_all_browsers(User.objects.get(pk=self.user.pk))
                        else:
                            revoke_browser(key)
                    finally:
                        close_old_connections()

                with ThreadPoolExecutor(max_workers=2) as executor:
                    restoring = executor.submit(restore)
                    revoking = executor.submit(revoke)
                    result = restoring.result(timeout=30)
                    revoking.result(timeout=30)
                probe = Client()
                for name in (BROWSER_COOKIE, REMEMBER_COOKIE):
                    if name in result.cookies:
                        probe.cookies[name] = result.cookies[name].value
                if REMEMBER_COOKIE not in probe.cookies:
                    probe.cookies[REMEMBER_COOKIE] = raw
                self.assertContains(probe.get('/login/'), 'id="passwordForm"')
                self.assertFalse(RememberBrowserFamily.objects.filter(revoked_at__isnull=True).exists())
                # Subsequent iteration must obtain proof for the new generation.
                self.user.refresh_from_db()

    def test_fresh_login_racing_logout_all_never_survives_with_old_generation(self):
        self.assertEqual(self.complete().status_code, 200)
        token = self.access()
        newcomer = self.make_browser()
        barrier = Barrier(2)

        def submit():
            close_old_connections()
            try:
                barrier.wait(timeout=10)
                return self.complete(browser=newcomer, token=token)
            finally:
                close_old_connections()

        def revoke():
            close_old_connections()
            try:
                barrier.wait(timeout=10)
                revoke_all_browsers(User.objects.get(pk=self.user.pk))
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as executor:
            authenticating = executor.submit(submit)
            revoking = executor.submit(revoke)
            result = authenticating.result(timeout=30)
            revoking.result(timeout=30)
        self.assertIn(result.status_code, (200, 403))
        self.assertFalse(RememberBrowserFamily.objects.filter(revoked_at__isnull=True).exists())
        self.assertContains(newcomer.get('/login/'), 'id="passwordForm"')
