#!/usr/bin/env node
// End-to-end test in real Firefox through geckodriver (WebDriver over HTTP, no
// client library): installs dist/firefox as a temporary add-on and uses a
// WebDriver virtual authenticator with PRF.
// Run: node build.mjs && GECKODRIVER=/path/to/geckodriver node tests/e2e/firefox.mjs
//      FIREFOX=/path/to/firefox overrides the browser; TC_E2E_HEADFUL=1 shows it.
//      A snap Firefox (Ubuntu) cannot read profiles in /tmp: set
//      GECKO_PROFILE_ROOT=~/snap/firefox/common/tmp (any folder the snap can read).
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { createServer as createHttpsServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { totp } from '../../src/lib/totp.js';
import { base32Decode } from '../../src/lib/base32.js';
import { loadQrFixture, rasterize, toPng } from '../qr-fixtures.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const xpi = join(root, 'dist', `touchcode-firefox-${pkg.version}.zip`);
const ADDON_ID = 'touchcode@tsubery.github.io';
const uuid = randomUUID();
const base = `moz-extension://${uuid}`;
const SECRET = 'JBSWY3DPEHPK3PXP';
const ELEMENT = 'element-6066-11e4-a52e-4f735466cecf';
const step = (msg) => console.log(`[firefox] ${msg}`);
assert.ok(process.env.GECKODRIVER, 'set GECKODRIVER to the geckodriver binary');

const port = await new Promise((resolve) => {
  const s = createServer().listen(0, () => {
    const { port: p } = s.address();
    s.close(() => resolve(p));
  });
});
const profileRoot = process.env.GECKO_PROFILE_ROOT ? ['--profile-root', process.env.GECKO_PROFILE_ROOT] : [];
// --allow-system-access: see goto().
const driver = spawn(process.env.GECKODRIVER, ['--port', String(port), '--allow-system-access', ...profileRoot], { stdio: ['ignore', 'pipe', 'pipe'] });
process.on('exit', () => driver.kill());
let driverLog = '';
driver.stdout.on('data', (d) => (driverLog += d));
driver.stderr.on('data', (d) => (driverLog += d));

async function wd(method, path, body) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const json = await res.json();
  if (json.value?.error) throw new Error(`${method} ${path}: ${json.value.error}: ${json.value.message}`);
  return json.value;
}
for (let i = 0; ; i++) {
  try {
    await wd('GET', '/status');
    break;
  } catch (err) {
    if (i > 50) throw err;
    await new Promise((r) => setTimeout(r, 100));
  }
}

// Files to upload must be readable by Firefox itself, which a snap Firefox cannot do in /tmp.
const mediaDir = mkdtempSync(join(process.env.GECKO_PROFILE_ROOT ?? tmpdir(), 'touchcode-ff-media-'));
const { sessionId } = await wd('POST', '/session', {
  capabilities: {
    alwaysMatch: {
      browserName: 'firefox',
      acceptInsecureCerts: true,
      webSocketUrl: false,
      'moz:firefoxOptions': {
        ...(process.env.FIREFOX ? { binary: process.env.FIREFOX } : {}),
        args: process.env.TC_E2E_HEADFUL ? [] : ['-headless'],
        prefs: {
          'network.dns.localDomains': 'touchcode.test',
          'network.proxy.type': 0,
          // A known moz-extension:// origin for the add-on.
          'extensions.webextensions.uuids': JSON.stringify({ [ADDON_ID]: uuid }),
          // WebAuthn goes to WebDriver's virtual authenticators, not real keys.
          'security.webauth.webauthn_enable_softtoken': true,
          'security.webauth.webauthn_enable_usbtoken': false,
          // Fake camera without a permission prompt.
          'media.navigator.streams.fake': true,
          'media.navigator.permission.disabled': true,
        },
      },
    },
  },
});
const S = `/session/${sessionId}`;
let failed = false;

const js = (fn, ...args) => wd('POST', `${S}/execute/sync`, { script: `return (${fn}).apply(null, arguments)`, args });
// Focused like a window the person just opened: Firefox refuses WebAuthn
// requests from a page that is not in the active, focused tab.
// Recent Firefox (162 at least) refuses WebDriver navigation to moz-extension://
// pages; the browser window itself (chrome context) may still open them.
async function goto(url) {
  try {
    await wd('POST', `${S}/url`, { url });
  } catch (err) {
    if (!/is not allowed in this context/.test(err.message)) throw err;
    await wd('POST', `${S}/moz/context`, { context: 'chrome' });
    try {
      await wd('POST', `${S}/execute/sync`, { script: 'openTrustedLinkIn(arguments[0], "current");', args: [url] });
    } finally {
      await wd('POST', `${S}/moz/context`, { context: 'content' });
    }
    const until = Date.now() + 15_000;
    for (;;) {
      const loaded = await wd('POST', `${S}/execute/sync`, { script: 'return location.href === arguments[0] && document.readyState === "complete";', args: [url] }).catch(() => false);
      if (loaded) break;
      assert.ok(Date.now() < until, `timed out opening ${url}`);
      await new Promise((res) => setTimeout(res, 100));
    }
  }
  await wd('POST', `${S}/window`, { handle: await wd('GET', `${S}/window`) });
}
async function find(css) {
  return (await wd('POST', `${S}/element`, { using: 'css selector', value: css }))[ELEMENT];
}
async function click(css) {
  await wd('POST', `${S}/element/${await find(css)}/click`, {});
}
async function type(css, text) {
  const id = await find(css);
  await wd('POST', `${S}/element/${id}/clear`, {});
  await wd('POST', `${S}/element/${id}/value`, { text });
}
async function waitFor(fn, what, ...args) {
  const until = Date.now() + 15_000;
  for (;;) {
    const value = await js(fn, ...args);
    if (value) return value;
    if (Date.now() > until) throw new Error(`timed out waiting for ${what}; status: ${await js(() => document.querySelector('#status')?.textContent)}`);
    await new Promise((r) => setTimeout(r, 150));
  }
}
const visible = (css) => waitFor((c) => { const e = document.querySelector(c); return e && !e.closest('[hidden]') && e.getClientRects().length > 0; }, `${css} visible`, css);
const waitStatus = (re) => waitFor((src) => { const t = document.querySelector('#status')?.textContent ?? ''; return new RegExp(src).test(t) && t; }, `status ${re}`, re.source);
const text = (css) => js((c) => document.querySelector(c)?.textContent ?? null, css);
const value = (css) => js((c) => document.querySelector(c)?.value ?? null, css);

try {
  const caps = await wd('GET', `${S}/window`).then(() => wd('POST', `${S}/execute/sync`, { script: 'return navigator.userAgent', args: [] }));
  step(`session ${sessionId}: ${caps}`);
  const addon = await wd('POST', `${S}/moz/addon/install`, { path: xpi, temporary: true });
  assert.equal(addon, ADDON_ID);
  step(`installed ${xpi} as ${base}`);

  // Virtual FIDO2 key with PRF and fingerprint (UV).
  const authenticatorId = await wd('POST', `${S}/webauthn/authenticator`, {
    protocol: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserConsenting: true, isUserVerified: true, extensions: ['prf'],
  });
  const signCount = async () => (await wd('GET', `${S}/webauthn/authenticator/${authenticatorId}/credentials`)).reduce((n, c) => n + c.signCount, 0);
  step(`virtual authenticator ${authenticatorId}`);

  await goto(`${base}/vault.html`);
  await visible('#v-create');
  assert.equal(await text('#storage-name'), 'This browser');
  assert.equal(await js(() => document.querySelector('#storage').open), false);
  const rpIds = await wd('POST', `${S}/execute/async`, { script: "const done = arguments[0]; import('./lib/webauthn.js').then((m) => done(m.localRpIds()));", args: [] });
  assert.deepEqual(rpIds, ['touchcode.invalid', uuid]);
  const granted = await wd('POST', `${S}/execute/async`, { script: "const done = arguments[0]; browser.permissions.contains({ origins: ['https://touchcode.invalid/*'] }).then(done);", args: [] });
  step(`vault page open; relying party candidates ${rpIds.join(', ')}; access to touchcode.invalid granted: ${granted}`);

  // Create the vault: enroll (touch 1), confirm the recovery code, create (touch 2).
  await type('#create-label', 'Virtual key');
  await click('#create-enroll');
  await visible('#create-step2');
  const recoveryCode = (await text('#create-code')).trim();
  await type('#create-confirm', recoveryCode.split('-').pop());
  await click('#create-finish');
  await visible('#v-unlocked');
  assert.equal(await js(() => [...document.querySelectorAll('#slots tr')].find((r) => /in use/.test(r.textContent))?.dataset.slotName), 'Virtual key');
  const slotRpIds = await wd('POST', `${S}/execute/async`, { script: "const done = arguments[0]; browser.storage.local.get('tc.cache').then((o) => done(o['tc.cache'].envelope.slots.filter((s) => s.type === 'fido2-prf').map((s) => s.rp_id)));", args: [] });
  assert.ok(slotRpIds.length === 1 && rpIds.includes(slotRpIds[0]));
  step(`vault created with the virtual key; its slot uses relying party ${slotRpIds[0]}`);

  // Registering the key for every browser: Firefox 150+ already did; older Firefox refuses clearly.
  if (slotRpIds[0] === 'touchcode.invalid') {
    assert.equal(await js(() => document.querySelectorAll('#slots button.share').length), 0);
    assert.equal(await js(() => document.querySelectorAll('#slots .one-browser').length), 0);
    step('key registered for every browser from the start; no "Use in other browsers" offered');
  } else {
    assert.match(await js(() => document.querySelector('#slots .one-browser').title), /^Works only in one Firefox install \(this one\)/);
    await click('#slots button.share');
    await waitStatus(/refused to use a security key here.*Firefox 150 or newer/);
    assert.equal(await js(() => document.querySelectorAll('#slots tr[data-slot-type="fido2-prf"]').length), 1, 'nothing added');
    step('this Firefox cannot register keys for every browser, and says so');
  }

  // Add a code from a QR image: Firefox has no BarcodeDetector, so this is jsQR in the worker.
  const qr = loadQrFixture('qr-example');
  const png = join(mediaDir, 'qr.png');
  writeFileSync(png, toPng(rasterize(qr.grid)));
  assert.equal(await js(() => 'BarcodeDetector' in globalThis), false);
  await click('#add-open');
  await visible('#add-qr');
  await wd('POST', `${S}/element/${await find('#add-qr')}/value`, { text: png });
  await waitStatus(/QR code read: Example/);
  assert.equal(await value('#add-uri'), qr.text);
  assert.equal(await value('#add-domains'), 'example.com');
  await type('#add-domains', 'touchcode.test');
  await click('#add');
  await waitStatus(/Added Example/);
  await visible('#codes .code');
  assert.equal(await text('#codes .code'), '••• •••', 'codes on the settings page start hidden');
  await click('#toggle-codes');
  const shown = (await waitFor(() => { const t = document.querySelector('#codes .code')?.textContent ?? ''; return /^\d{3} \d{3}$/.test(t) && t; }, 'code')).replace(' ', '');
  const now = Date.now();
  const expected = await Promise.all([now - 2000, now].map(async (t) => (await totp(base32Decode(SECRET), { timeMs: t })).code));
  assert.ok(expected.includes(shown), `code ${shown} must match RFC 6238`);
  step(`QR image decoded by jsQR in a worker; code ${shown} matches RFC 6238`);

  // Webcam: Firefox's fake camera shows no QR code, so check it starts and stops.
  await click('#add-open');
  await click('#add-panel [data-method="webcam"]');
  await waitFor(() => /Hold the QR code/.test(document.querySelector('#cam-status').textContent), 'camera on');
  assert.equal(await js(() => !!document.querySelector('#cam-video').srcObject?.active), true);
  await click('#add-panel [data-method="uri"]');
  assert.equal(await js(() => document.querySelector('#cam-video').srcObject), null);
  await click('#add-cancel');
  step('webcam starts with the fake camera and stops when leaving the tab');

  // The codes window takes a touch every time, even while the settings page is unlocked.
  for (const round of [1, 2]) {
    const before = await signCount();
    await goto(`${base}/codes.html`);
    await visible('#codes');
    assert.equal(await js(() => document.querySelectorAll('.code').length), 0, 'other codes stay hidden by default');
    await click('#show-all');
    await waitFor(() => /^\d{3} \d{3}$/.test(document.querySelector('#list .code')?.textContent ?? ''), 'code in codes window');
    // Firefox also counts its silent pre-check of the allowed credentials, so only "rose" is certain.
    assert.ok((await signCount()) > before, `opening ${round} used the key`);
  }
  step('codes window asks for the key each time it opens');

  // Lock, then unlock with the key and with the recovery code.
  await goto(`${base}/vault.html`);
  await visible('#v-unlocked');
  await click('#lock');
  await visible('#v-locked');
  assert.match(await text('#locked-keys'), /Virtual key/);
  await click('#unlock-key');
  await visible('#v-unlocked');
  await click('#lock');
  await visible('#v-locked');
  await js(() => (document.querySelector('#recovery-unlock').open = true));
  await type('#unlock-code', recoveryCode);
  await click('#unlock-code-btn');
  await visible('#v-unlocked');
  step('locked and unlocked with the key and with the recovery code');

  // Second key: a second virtual authenticator.
  await type('#newkey-label', 'Spare key');
  const spare = await wd('POST', `${S}/webauthn/authenticator`, {
    protocol: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserConsenting: true, isUserVerified: true, extensions: ['prf'],
  });
  await wd('DELETE', `${S}/webauthn/authenticator/${authenticatorId}`);
  await click('#add-key');
  await waitStatus(/Added key “Spare key”/);
  assert.match(await text('#slots'), /Spare key/);
  await click('#lock');
  await visible('#v-locked');
  await click('#unlock-key');
  await visible('#v-unlocked');
  assert.equal(await js(() => [...document.querySelectorAll('#slots tr')].find((r) => /in use/.test(r.textContent))?.dataset.slotName), 'Spare key');
  step('second key enrolled and unlocks on its own');

  // Revoke the first key: no touch of the other one, which still unlocks.
  const acceptDialog = async (re) => {
    const until = Date.now() + 15_000;
    for (;;) {
      const message = await wd('GET', `${S}/alert/text`).catch(() => null);
      if (message) {
        assert.match(message, re);
        await wd('POST', `${S}/alert/accept`, {});
        return;
      }
      assert.ok(Date.now() < until, `no dialog ${re}`);
      await new Promise((r) => setTimeout(r, 150));
    }
  };
  const spareSigns = async () => (await wd('GET', `${S}/webauthn/authenticator/${spare}/credentials`)).reduce((n, c) => n + c.signCount, 0);
  const signsBefore = await spareSigns();
  await click('#slots tr[data-slot-name="Virtual key"] button.revoke');
  await acceptDialog(/Everything else that opens it keeps working/);
  await acceptDialog(/Delete the \d+ older version/);
  await waitStatus(/“Virtual key” was revoked/);
  assert.equal(await spareSigns(), signsBefore, 'revoking takes no touch');
  await click('#lock');
  await visible('#v-locked');
  await click('#unlock-key');
  await visible('#v-unlocked');
  assert.equal(await js(() => document.querySelectorAll('#slots tr[data-slot-type="fido2-prf"]').length), 1);
  await click('#lock');
  await visible('#v-locked');
  await js(() => (document.querySelector('#recovery-unlock').open = true));
  await type('#unlock-code', recoveryCode);
  await click('#unlock-code-btn');
  await visible('#v-unlocked');
  step('first key revoked without a touch; the second key and the recovery code still unlock');
  await checkToolbar(recoveryCode, spare);

  step('ALL FIREFOX CHECKS PASSED');
} catch (err) {
  failed = true;
  console.error('[firefox] FAILED:', err);
  console.error('[firefox] geckodriver log tail:\n' + driverLog.split('\n').slice(-30).join('\n'));
} finally {
  await wd('DELETE', S).catch(() => {});
  driver.kill();
  rmSync(mediaDir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);


// Exercise Firefox's actual action button, temporary tab permission and
// script injection on two loopback HTTPS origins, without API overrides.
async function checkToolbar(recovery, spare) {
  const key = join(mediaDir, 'key.pem');
  const cert = join(mediaDir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-keyout', key, '-out', cert, '-subj', '/CN=touchcode.test'], { stdio: 'ignore' });
  const servers = [];
  const site = async () => {
    const server = createHttpsServer({ key: readFileSync(key), cert: readFileSync(cert) }, (_, res) => {
      res.setHeader('Content-Type', 'text/html');
      res.end('<input id="otp" autocomplete="one-time-code">');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    return `https://touchcode.test:${server.address().port}/`;
  };
  const toolbar = async () => {
    await wd('POST', `${S}/moz/context`, { context: 'chrome' });
    try {
      const id = ADDON_ID.toLowerCase().replace(/[^a-z0-9_-]/g, '_') + '-browser-action';
      await js((widget) => CustomizableUI.addWidgetToArea(widget, CustomizableUI.AREA_NAVBAR), id);
      await click('#' + id + ' .unified-extensions-item-action-button');
    } finally {
      await wd('POST', `${S}/moz/context`, { context: 'content' });
    }
  };
  try {
    const first = await site();
    const second = await site();
    await goto(first);
    await visible('#otp');
    const original = await wd('GET', `${S}/window`);
    const windows = () => wd('GET', `${S}/window/handles`);
    const before = await windows();
    await toolbar();
    await waitFor(() => /^\d{6}$/.test(document.querySelector('#otp')?.value), 'toolbar fill');
    for (let i = 0; i < 50 && (await windows()).length > before.length; i++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.deepEqual((await windows()).sort(), before.sort(), 'successful fill closes the popup');
    step('toolbar grant and real script injection filled the bound HTTPS host');
    await goto(first);
    await visible('#otp');
    await wd('DELETE', `${S}/webauthn/authenticator/${spare}`);
    await toolbar();
    const popup = await waitForWindow();
    async function waitForWindow() {
      for (let i = 0; i < 100; i++) {
        const handle = (await windows()).find((w) => !before.includes(w));
        if (handle) return handle;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      throw new Error('Toolbar window did not open');
    }
    const focus = (handle) => wd('POST', `${S}/window`, { handle });
    await focus(popup);
    await visible('#touch');
    await focus(original);
    await goto(second);
    await visible('#otp');
    await focus(popup);
    await js(() => (document.querySelector('details').open = true));
    await type('#code', recovery);
    await click('#use-code');
    await visible('#matches .code');
    await click('#matches button.primary');
    await waitStatus(/page changed|permission|access|inject|host/i);
    await wd('DELETE', `${S}/window`);
    await focus(original);
    assert.equal(await value('#otp'), '');
    step('navigating during unlock prevented both automatic and manual fill');
  } finally {
    for (const server of servers) server.close();
  }
}
