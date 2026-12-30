import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../web_assets/authentication/sso_login.js', import.meta.url), 'utf8');
const complete = '/login/session/';
const login = '/api/auth/login/';
const mfa = '/api/auth/mfa/verify/';
const enrollmentRequest = '/api/auth/phone-enrollment/request/';
const enrollmentVerify = '/api/auth/phone-enrollment/verify/';
const enrollmentOffered = {
    access: 'synthetic-original-access',
    refresh: 'synthetic-original-refresh',
    phone_enrollment_token: 'synthetic-enrollment-token',
};
const whatsappUrl = 'https://wa.me/628111111111?text=OTP';
const reverseChallenge = { method: 'reverse', whatsapp_url: whatsappUrl, retry_after: 60 };

function page({ pkce = null, google = false, manageIdentity = false, whatsapp = false } = {}) {
    const ids = ['status', 'methods', 'mfaForm', 'mfaToken', 'emailMethod', 'waMethod', 'passwordForm',
        'waForm', 'email', 'phone', 'password', 'cancelMfa', 'changePhone', 'waMode', 'otp', 'waCode',
        'waReverse', 'waChat', 'waSubmit', 'passkeyButton', 'rememberMe', 'rememberChoice', 'phoneEnrollmentForm',
        'enrollmentPhone', 'enrollmentCode', 'enrollmentChat', 'enrollmentOtp', 'enrollmentSubmit', 'enrollmentActions',
        'enrollmentChangePhone', 'enrollmentResend', 'enrollmentSkip', 'enrollmentFields', 'phoneEnrollmentChoice',
        'offerPhoneEnrollment'];
    let focused;
    const elements = new Map(ids.map(id => [id, {
        value: '', checked: false, disabled: false, textContent: '',
        hidden: ['waForm', 'mfaForm', 'phoneEnrollmentForm', 'enrollmentCode', 'enrollmentActions'].includes(id),
        classList: { toggle() {} }, focus() { focused = id; }, setAttribute(name, value) { this[name] = value; },
        removeAttribute(name) { delete this[name]; },
    }]));
    if (google) elements.set('googleButton', { clientWidth: 300 });
    elements.set('sso-login-config', { textContent: JSON.stringify({ pkce, manageIdentity, whatsapp, googleClientId: google ? 'synthetic-google-client' : '', reverseWhatsApp: '628111111111' }) });
    const calls = [];
    const responses = new Map();
    const assigned = [];
    const scripts = [];
    let googleCallback;
    const window = {
        PublicKeyCredential: class {},
        location: { assign: value => assigned.push(value) },
        google: { accounts: { id: { initialize: options => { googleCallback = options.callback; }, renderButton() {} } } },
    };
    Object.defineProperties(window, {
        localStorage: { get() { throw new Error('Login must not persist browser-readable credentials.'); } },
        sessionStorage: { get() { throw new Error('Login must not persist browser-readable credentials.'); } },
    });
    const navigator = { credentials: { get: async () => ({
        id: 'synthetic-passkey', rawId: new Uint8Array([1]).buffer, type: 'public-key',
        response: { authenticatorData: new Uint8Array([2]).buffer, clientDataJSON: new Uint8Array([3]).buffer,
            signature: new Uint8Array([4]).buffer, userHandle: null },
    }) } };
    const document = {
        getElementById: id => elements.get(id) ?? null,
        querySelector: () => ({ value: 'synthetic-csrf' }),
        querySelectorAll: () => [...elements].filter(([id, element]) =>
            /Button|Method|Submit|cancelMfa|changePhone|enrollmentSkip|enrollmentResend|enrollmentChangePhone/.test(id)
            && !element.disabled).map(([, element]) => element),
        createElement: () => ({}), head: { appendChild: script => scripts.push(script) },
    };
    const fetch = async (path, options) => {
        const body = options.body ? JSON.parse(options.body) : undefined;
        calls.push({ path, body, headers: options.headers });
        const queue = responses.get(path) ?? [];
        assert.ok(queue.length, 'Unexpected request: ' + path);
        const { data, status = 200 } = queue.shift();
        return Response.json(data, { status });
    };
    runInNewContext(source, { document, window, navigator, fetch, AbortController, setTimeout, clearTimeout, atob, btoa, Uint8Array, URLSearchParams });
    const queue = (path, data, status = 200) => {
        if (!responses.has(path)) responses.set(path, []);
        responses.get(path).push({ data, status });
    };
    const settle = async () => {
        for (let i = 0; i < 12; i++) await new Promise(resolve => setImmediate(resolve));
    };
    const submit = async id => { elements.get(id).onsubmit({ preventDefault() {} }); await settle(); };
    const finishWith = (data = { access: 'synthetic-full-access' }) => {
        queue(login, data); queue(complete, { redirect_url: 'https://app.example/callback?code=synthetic' });
    };
    const offerEnrollment = (path = login) => {
        elements.get('offerPhoneEnrollment').checked = true;
        queue(path, enrollmentOffered);
        queue(complete, { redirect_url: '/login/' });
    };
    return { elements, calls, assigned, scripts, queue, settle, submit, finishWith, offerEnrollment, focused: () => focused,
        googleSignIn: () => googleCallback({ credential: 'synthetic-google-assertion' }) };
}

test('ordinary login explicitly sends remember_me=false and preserves PKCE without storing tokens', async () => {
    const pkce = { client_id: 'app', redirect_uri: 'https://app.example/callback', state: 'synthetic-state', code_challenge: 'a'.repeat(43), code_challenge_method: 'S256' };
    const ui = page({ pkce });
    ui.finishWith({ access: 'synthetic-full-access', refresh: 'must-not-be-stored' });
    await ui.submit('passwordForm');
    assert.deepEqual(ui.calls.find(call => call.path === complete).body, { ...pkce, remember_me: false });
    assert.equal(ui.calls.find(call => call.path === complete).headers.Authorization, 'Bearer synthetic-full-access');
    assert.equal(ui.calls[0].body.remember_me, undefined);
    assert.equal(ui.calls[0].body.offer_phone_enrollment, undefined);
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, true);
    assert.equal(ui.assigned.length, 1);
});

test('remember choice survives method switching and MFA; no browser session is created before MFA', async () => {
    const ui = page();
    ui.elements.get('rememberMe').checked = true;
    ui.elements.get('waMethod').onclick();
    ui.elements.get('emailMethod').onclick();
    assert.equal(ui.elements.get('rememberMe').checked, true);
    ui.queue(login, { mfa_required: true, token: 'synthetic-mfa-challenge' });
    await ui.submit('passwordForm');
    assert.equal(ui.calls.filter(call => call.path === complete).length, 0);
    assert.equal(ui.elements.get('mfaForm').hidden, false);
    ui.queue(mfa, { access: 'synthetic-mfa-access' });
    ui.queue(complete, { redirect_url: '/login/' });
    ui.elements.get('mfaToken').value = '123456';
    await ui.submit('mfaForm');
    assert.deepEqual(ui.calls.find(call => call.path === complete).body, { remember_me: true });
    assert.equal(ui.calls.find(call => call.path === complete).headers.Authorization, 'Bearer synthetic-mfa-access');
    assert.equal(ui.calls.find(call => call.path === mfa).body.offer_phone_enrollment, undefined);
});

test('canceling MFA preserves the browser preference and allows changing it before a new login', async () => {
    const ui = page();
    ui.elements.get('rememberMe').checked = true;
    ui.queue(login, { mfa_required: true, token: 'synthetic-mfa-challenge' });
    await ui.submit('passwordForm');
    ui.elements.get('cancelMfa').onclick();
    assert.equal(ui.elements.get('rememberMe').checked, true);
    assert.equal(ui.elements.get('methods').hidden, false);
    ui.elements.get('rememberMe').checked = false;
    ui.finishWith();
    await ui.submit('passwordForm');
    assert.equal(ui.calls.find(call => call.path === complete).body.remember_me, false);
});

test('WhatsApp completion uses the same checked preference after OTP verification', async () => {
    const ui = page();
    ui.elements.get('rememberMe').checked = true;
    ui.elements.get('offerPhoneEnrollment').checked = true;
    ui.elements.get('waMethod').onclick();
    ui.elements.get('phone').value = '081111111111';
    ui.elements.get('waMode').value = 'push';
    ui.queue('/api/auth/wa/send-otp/', { phone: '628111111111' });
    await ui.submit('waForm');
    assert.equal(ui.calls.filter(call => call.path === complete).length, 0);
    ui.queue('/api/auth/wa/verify-otp/', { access: 'synthetic-wa-access' });
    ui.queue(complete, { redirect_url: '/login/' });
    await ui.submit('waForm');
    assert.equal(ui.calls.find(call => call.path === complete).body.remember_me, true);
    assert.equal(ui.calls[0].body.offer_phone_enrollment, undefined);
    assert.equal(ui.calls[1].body.offer_phone_enrollment, undefined);
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, true);
});

test('Google completion uses the central Remember me choice', async () => {
    const ui = page({ google: true });
    ui.elements.get('rememberMe').checked = true;
    ui.queue('/api/auth/google-login/', { access: 'synthetic-google-access' });
    ui.queue(complete, { redirect_url: '/login/' });
    ui.scripts[0].onload();
    ui.googleSignIn();
    await ui.settle();
    assert.equal(ui.calls.find(call => call.path === complete).body.remember_me, true);
    assert.equal(ui.calls[0].body.offer_phone_enrollment, undefined);
});

test('passkey completion uses the central Remember me choice', async () => {
    const ui = page();
    ui.elements.get('rememberMe').checked = true;
    ui.queue('/api/auth/passkeys/login/begin/', { challenge: 'YQ', allowCredentials: [] });
    ui.queue('/api/auth/passkeys/login/complete/', { access: 'synthetic-passkey-access' });
    ui.queue(complete, { redirect_url: '/login/' });
    ui.elements.get('passkeyButton').onclick();
    await ui.settle();
    assert.equal(ui.calls.find(call => call.path === complete).body.remember_me, true);
    assert.equal(ui.calls[1].body.offer_phone_enrollment, undefined);
});

test('a failed session completion leaves the choice intact and displays a retryable error', async () => {
    const ui = page();
    ui.elements.get('rememberMe').checked = true;
    ui.queue(login, { access: 'synthetic-full-access' });
    ui.queue(complete, { detail: 'Try again later.' }, 503);
    await ui.submit('passwordForm');
    assert.equal(ui.assigned.length, 0);
    assert.equal(ui.elements.get('rememberMe').checked, true);
    assert.equal(ui.elements.get('status').textContent, 'Try again later.');
    ui.finishWith();
    await ui.submit('passwordForm');
    assert.equal(ui.assigned.length, 1);
});

test('opted-in reverse phone enrollment follows MFA, preserves PKCE, and applies Remember me before OTP verification', async () => {
    const pkce = { client_id: 'app', redirect_uri: 'https://app.example/callback', state: 'state', code_challenge: 'a'.repeat(43), code_challenge_method: 'S256' };
    const ui = page({ pkce });
    ui.elements.get('rememberMe').checked = true;
    ui.elements.get('offerPhoneEnrollment').checked = true;
    ui.queue(login, { mfa_required: true, token: 'synthetic-mfa-challenge' });
    await ui.submit('passwordForm');
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, true);
    assert.equal(ui.calls.length, 1);
    assert.equal(ui.calls[0].body.offer_phone_enrollment, true);

    ui.offerEnrollment(mfa);
    ui.elements.get('mfaToken').value = '123456';
    await ui.submit('mfaForm');
    assert.equal(ui.elements.get('mfaForm').hidden, true);
    assert.equal(ui.elements.get('mfaToken').value, '');
    assert.equal(ui.elements.get('methods').hidden, true);
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, false);
    assert.equal(ui.elements.get('phoneEnrollmentChoice').hidden, true);
    assert.equal(ui.elements.get('rememberChoice').hidden, true);
    assert.equal(ui.focused(), 'enrollmentPhone');
    assert.equal(ui.calls[1].body.offer_phone_enrollment, true);
    assert.deepEqual(ui.calls[2].body, { remember_me: true });
    assert.equal(ui.calls[2].path, complete);
    assert.equal(ui.calls[2].headers.Authorization, 'Bearer synthetic-original-access');
    assert.deepEqual(ui.assigned, []);

    ui.queue(enrollmentRequest, reverseChallenge);
    ui.elements.get('enrollmentPhone').value = '+62 811-1111-1111';
    await ui.submit('phoneEnrollmentForm');
    assert.deepEqual(ui.calls.at(-1).body, { phone_enrollment_token: enrollmentOffered.phone_enrollment_token, phone_number: '+6281111111111' });
    assert.equal(ui.calls.at(-1).headers.Authorization, undefined);
    assert.equal(ui.elements.get('enrollmentCode').hidden, false);
    assert.equal(ui.elements.get('enrollmentChat').href, whatsappUrl);
    assert.equal(ui.elements.get('enrollmentOtp').required, true);
    assert.equal(ui.focused(), 'enrollmentChat');
    assert.match(ui.elements.get('status').textContent, /60 detik/);
    assert.equal(ui.calls.filter(call => call.path === complete).length, 1);
    assert.deepEqual(ui.assigned, []);

    ui.queue(enrollmentVerify, { access: 'synthetic-verified-access', refresh: 'synthetic-refresh' });
    ui.elements.get('enrollmentOtp').value = '654321';
    await ui.submit('phoneEnrollmentForm');
    assert.deepEqual(ui.calls.at(-1).body, { phone_enrollment_token: enrollmentOffered.phone_enrollment_token, otp: '654321' });
    assert.equal(ui.calls.at(-1).headers.Authorization, undefined);
    assert.equal(ui.calls.at(-1).path, enrollmentVerify);
    assert.equal(ui.elements.get('enrollmentPhone').value, '');
    assert.equal(ui.elements.get('enrollmentOtp').value, '');
    assert.equal(ui.elements.get('enrollmentChat').href, undefined);
    assert.deepEqual(ui.assigned, ['/login/?' + new URLSearchParams(pkce)]);
});

test('Google completion opens phone enrollment and ignores a second Google result during enrollment', async () => {
    const ui = page({ google: true });
    ui.offerEnrollment('/api/auth/google-login/');
    ui.scripts[0].onload();
    ui.googleSignIn();
    await ui.settle();
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, false);
    ui.googleSignIn();
    await ui.settle();
    assert.equal(ui.calls.length, 2);
    assert.equal(ui.calls[0].body.offer_phone_enrollment, true);
    assert.equal(ui.calls[1].path, complete);
    assert.equal(ui.assigned.length, 0);
});

test('passkey completion requests optional enrollment after creating the browser session', async () => {
    const ui = page();
    ui.queue('/api/auth/passkeys/login/begin/', { challenge: 'YQ', allowCredentials: [] });
    ui.offerEnrollment('/api/auth/passkeys/login/complete/');
    ui.elements.get('passkeyButton').onclick();
    await ui.settle();
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, false);
    assert.equal(ui.calls[0].body, undefined);
    assert.equal(ui.calls[1].body.offer_phone_enrollment, true);
    assert.equal(ui.calls[2].path, complete);
    assert.deepEqual(ui.assigned, []);
});

test('a requested phone offer without an enrollment credential continues ordinary login', async () => {
    const pkce = { client_id: 'app', redirect_uri: 'https://app.example/callback', state: 'state' };
    const ui = page({ pkce });
    ui.elements.get('offerPhoneEnrollment').checked = true;
    ui.finishWith();
    await ui.submit('passwordForm');
    assert.equal(ui.calls[0].body.offer_phone_enrollment, true);
    assert.deepEqual(ui.calls[1].body, { ...pkce, remember_me: false });
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, true);
    assert.equal(ui.assigned.length, 1);
});

test('reverse phone enrollment supports retry, a new chat link and changing the requested number', async () => {
    const ui = page();
    ui.offerEnrollment();
    await ui.submit('passwordForm');
    ui.elements.get('enrollmentPhone').value = 'abc';
    await ui.submit('phoneEnrollmentForm');
    assert.match(ui.elements.get('status').textContent, /nomor WhatsApp yang valid/);
    assert.equal(ui.calls.length, 2);

    ui.elements.get('enrollmentPhone').value = '081111111111';
    ui.queue(enrollmentRequest, { detail: 'Coba lagi.' }, 503);
    await ui.submit('phoneEnrollmentForm');
    assert.equal(ui.elements.get('status').textContent, 'Coba lagi.');
    assert.equal(ui.elements.get('enrollmentPhone').disabled, false);

    ui.queue(enrollmentRequest, reverseChallenge);
    await ui.submit('phoneEnrollmentForm');
    ui.elements.get('enrollmentOtp').value = '123456';
    ui.queue(enrollmentVerify, { detail: 'Kode tidak valid.' }, 400);
    await ui.submit('phoneEnrollmentForm');
    assert.equal(ui.elements.get('enrollmentCode').hidden, false);
    assert.equal(ui.elements.get('status').textContent, 'Kode tidak valid.');
    assert.equal(ui.calls.filter(call => call.path === complete).length, 1);

    const replacementUrl = 'https://wa.me/628222222222?text=OTP';
    ui.queue(enrollmentRequest, { ...reverseChallenge, whatsapp_url: replacementUrl });
    ui.elements.get('enrollmentResend').onclick();
    await ui.settle();
    assert.equal(ui.calls.at(-1).body.phone_number, '081111111111');
    assert.equal(ui.elements.get('enrollmentOtp').value, '');
    assert.equal(ui.elements.get('enrollmentChat').href, replacementUrl);
    assert.equal(ui.focused(), 'enrollmentChat');

    ui.elements.get('enrollmentChangePhone').onclick();
    assert.equal(ui.elements.get('enrollmentPhone').disabled, false);
    assert.equal(ui.elements.get('enrollmentCode').hidden, true);
    assert.equal(ui.elements.get('enrollmentChat').href, undefined);
    assert.equal(ui.elements.get('enrollmentOtp').required, false);
    assert.equal(ui.focused(), 'enrollmentPhone');
    ui.elements.get('enrollmentPhone').value = '082222222222';
    ui.queue(enrollmentRequest, reverseChallenge);
    await ui.submit('phoneEnrollmentForm');
    assert.equal(ui.calls.at(-1).body.phone_number, '082222222222');
    assert.equal(ui.elements.get('enrollmentChat').href, whatsappUrl);
});

test('reverse phone enrollment rejects chat links outside the expected WhatsApp URL', async () => {
    const ui = page();
    ui.offerEnrollment();
    await ui.submit('passwordForm');
    ui.elements.get('enrollmentPhone').value = '081111111111';
    for (const whatsapp_url of ['http://wa.me/628111111111?text=OTP', 'https://wa.me.example/628111111111?text=OTP', 'javascript:alert(1)']) {
        ui.queue(enrollmentRequest, { ...reverseChallenge, whatsapp_url });
        await ui.submit('phoneEnrollmentForm');
        assert.equal(ui.elements.get('enrollmentChat').href, undefined);
        assert.equal(ui.elements.get('enrollmentCode').hidden, true);
        assert.equal(ui.elements.get('enrollmentPhone').disabled, false);
        assert.match(ui.elements.get('status').textContent, /Tautan WhatsApp/);
    }
    assert.deepEqual(ui.assigned, []);
});

test('skipping after opening the code step resumes the original application sign-in', async () => {
    const pkce = { client_id: 'app', redirect_uri: 'https://app.example/callback', state: 'state' };
    const ui = page({ pkce });
    ui.elements.get('rememberMe').checked = true;
    ui.offerEnrollment();
    await ui.submit('passwordForm');
    ui.elements.get('enrollmentPhone').value = '081111111111';
    ui.queue(enrollmentRequest, reverseChallenge);
    await ui.submit('phoneEnrollmentForm');
    ui.elements.get('enrollmentSkip').onclick();
    ui.elements.get('enrollmentSkip').onclick();
    await ui.submit('phoneEnrollmentForm');
    assert.equal(ui.calls.length, 3);
    assert.equal(ui.elements.get('enrollmentPhone').value, '');
    assert.equal(ui.elements.get('enrollmentChat').href, undefined);
    assert.deepEqual(ui.calls[1].body, { remember_me: true });
    assert.deepEqual(ui.assigned, ['/login/?' + new URLSearchParams(pkce)]);
});

test('provider failure leaves the skip action available for direct sign-in', async () => {
    const ui = page();
    ui.offerEnrollment();
    await ui.submit('passwordForm');
    ui.elements.get('enrollmentPhone').value = '081111111111';
    ui.queue(enrollmentRequest, { detail: 'WhatsApp belum tersedia.' }, 503);
    await ui.submit('phoneEnrollmentForm');
    assert.equal(ui.elements.get('status').textContent, 'WhatsApp belum tersedia.');
    assert.equal(ui.elements.get('enrollmentSkip').disabled, false);
    ui.elements.get('enrollmentSkip').onclick();
    assert.equal(ui.calls.filter(call => call.path === complete).length, 1);
    assert.deepEqual(ui.assigned, ['/login/']);
});

test('expiry clears enrollment details while leaving skip available', async () => {
    const ui = page();
    ui.offerEnrollment();
    await ui.submit('passwordForm');
    ui.elements.get('enrollmentPhone').value = '081111111111';
    ui.queue(enrollmentRequest, reverseChallenge);
    await ui.submit('phoneEnrollmentForm');
    ui.elements.get('enrollmentOtp').value = '123456';
    ui.queue(enrollmentVerify, { error: 'phone_enrollment_expired' }, 401);
    await ui.submit('phoneEnrollmentForm');
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, false);
    assert.equal(ui.elements.get('enrollmentFields').hidden, true);
    assert.equal(ui.elements.get('enrollmentSkip').disabled, false);
    assert.equal(ui.elements.get('enrollmentChat').href, undefined);
    assert.match(ui.elements.get('status').textContent, /Pilih Lewati/);
    ui.elements.get('enrollmentSkip').onclick();
    assert.equal(ui.calls.filter(call => call.path === complete).length, 1);
    assert.deepEqual(ui.assigned, ['/login/']);
});

test('identity management reauthentication never opens optional enrollment', async () => {
    const ui = page({ manageIdentity: true });
    ui.elements.get('offerPhoneEnrollment').checked = true;
    ui.queue(login, enrollmentOffered);
    ui.queue(complete, { redirect_url: '/account/security/' });
    await ui.submit('passwordForm');
    assert.equal(ui.calls[0].body.offer_phone_enrollment, undefined);
    assert.deepEqual(ui.calls[1].body, { remember_me: false, manage_identity: true });
    assert.equal(ui.elements.get('phoneEnrollmentForm').hidden, true);
    assert.deepEqual(ui.assigned, ['/account/security/']);
});

test('WhatsApp sign-up link starts the existing reverse OTP method', () => {
    const ui = page({ whatsapp: true });
    assert.equal(ui.elements.get('passwordForm').hidden, true);
    assert.equal(ui.elements.get('waForm').hidden, false);
    assert.equal(ui.elements.get('waMode').value, 'reverse');
    assert.equal(ui.focused(), 'phone');
});
