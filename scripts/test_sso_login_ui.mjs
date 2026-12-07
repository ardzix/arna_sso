import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../web_assets/authentication/sso_login.js', import.meta.url), 'utf8');
const complete = '/login/session/';
const login = '/api/auth/login/';
const mfa = '/api/auth/mfa/verify/';

function page({ pkce = null, google = false } = {}) {
    const ids = ['status', 'methods', 'mfaForm', 'mfaToken', 'emailMethod', 'waMethod', 'passwordForm',
        'waForm', 'email', 'phone', 'password', 'cancelMfa', 'changePhone', 'waMode', 'otp', 'waCode',
        'waReverse', 'waChat', 'waSubmit', 'passkeyButton', 'rememberMe'];
    const elements = new Map(ids.map(id => [id, {
        value: '', checked: false, disabled: false, hidden: false, textContent: '',
        classList: { toggle() {} }, focus() {}, setAttribute(name, value) { this[name] = value; },
        removeAttribute(name) { delete this[name]; },
    }]));
    if (google) elements.set('googleButton', { clientWidth: 300 });
    elements.set('sso-login-config', { textContent: JSON.stringify({ pkce, googleClientId: google ? 'synthetic-google-client' : '', reverseWhatsApp: '628111111111' }) });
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
        querySelectorAll: () => [...elements].filter(([id, element]) => /Button|Method|Submit|cancelMfa|changePhone/.test(id) && !element.disabled).map(([, element]) => element),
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
    runInNewContext(source, { document, window, navigator, fetch, AbortController, setTimeout, clearTimeout, atob, btoa, Uint8Array });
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
    return { elements, calls, assigned, scripts, queue, settle, submit, finishWith,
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
