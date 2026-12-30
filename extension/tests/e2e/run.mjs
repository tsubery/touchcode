#!/usr/bin/env node
// End-to-end test in real Chromium:
//   - loads dist/chrome as an unpacked extension (pinned ID)
//   - emulates a FIDO2 security key with PRF + user verification via CDP
//   - starts with the vault in browser storage, exports it, moves it to the
//     fake Homefolder (CORS over HTTP) and back
//   - adds codes from a QR image and from a fake webcam showing a QR code
//   - checks that the codes window takes a touch every time it opens
//   - starts with site access withheld, so the first key is browser-only, then
//     restores it and registers that key for every browser
// Run: npm run test:e2e   (TC_E2E_VERBOSE=1 for browser console + server logs)
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { FakeHomefolder } from '../fake-homefolder.mjs';
import { totp } from '../../src/lib/totp.js';
import { base32Decode } from '../../src/lib/base32.js';
import { fillOtpInPage } from '../../src/lib/fill.js';
import { setLogLevel } from '../../src/lib/log.js';
import { loadQrFixture, rasterize, toPng, toY4m } from '../qr-fixtures.mjs';

setLogLevel('warn');
// Resolve Playwright via require so a globally installed copy (NODE_PATH) works too.
const { chromium } = createRequire(import.meta.url)('playwright');
const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const extDir = join(root, 'dist', 'chrome');
const ids = JSON.parse(readFileSync(join(root, 'dist', 'ids.json'), 'utf8'));
const verbose = !!process.env.TC_E2E_VERBOSE;
const SECRET = 'JBSWY3DPEHPK3PXP';
const TOKEN = 'e2e-token-0123456789';
const step = (msg) => console.log(`[e2e] ${msg}`);

const server = new FakeHomefolder({ verbose });
const http = await server.listen(0);
server.tenantOrigin = `http://127.0.0.1:${http.address().port}`;
server.addToken(TOKEN, { name: 'Touchcode (Chrome)', folder: 'secrets/totp', operations: ['list', 'read', 'create'] });
step(`fake Homefolder at ${server.tenantOrigin}`);

const userDataDir = mkdtempSync(join(tmpdir(), 'touchcode-e2e-'));
const mediaDir = mkdtempSync(join(tmpdir(), 'touchcode-e2e-media-'));
const qrExample = loadQrFixture('qr-example');
const qrSecond = loadQrFixture('qr-second');
const webcamVideo = join(mediaDir, 'webcam.y4m');
writeFileSync(webcamVideo, toY4m(rasterize(qrSecond.grid, { scale: 6, width: 640, height: 480 })));
const context = await chromium.launchPersistentContext(userDataDir, {
  channel: 'chromium',
  headless: true,
  args: [
    `--disable-extensions-except=${extDir}`,
    `--load-extension=${extDir}`,
    '--use-fake-ui-for-media-stream',
    '--use-fake-device-for-media-stream',
    `--use-file-for-fake-video-capture=${webcamVideo}`,
  ],
});
let failed = false;
try {
  let [worker] = context.serviceWorkers();
  worker ??= await context.waitForEvent('serviceworker');
  const extId = new URL(worker.url()).host;
  assert.equal(extId, ids.chromeId, 'manifest key must pin the extension ID');
  step(`extension loaded with pinned ID ${extId}`);

  // Withhold the extension's site access as a person can on chrome://extensions,
  // like a version without access to the shared relying party.
  const sharedHosts = ['https://touchcode.invalid/*'];
  const hasSharedAccess = () => worker.evaluate((origins) => chrome.permissions.contains({ origins }), sharedHosts);
  const admin = await context.newPage();
  await admin.goto('chrome://extensions/');
  const setSiteAccess = (hostAccess) => admin.evaluate(([extensionId, access]) => chrome.developerPrivate.updateExtensionConfiguration({ extensionId, hostAccess: access }), [extId, hostAccess]);
  assert.equal(await hasSharedAccess(), true, 'granted at install');
  await setSiteAccess('ON_CLICK');
  assert.equal(await hasSharedAccess(), false);

  const page = await context.newPage();
  page.on('console', (m) => (verbose || m.type() === 'error') && console.log(`  [browser ${m.type()}] ${m.text()}`));
  page.on('pageerror', (e) => console.log('  [pageerror]', e.message));
  await page.goto(`chrome-extension://${extId}/vault.html`);

  // Virtual FIDO2 key with hmac-secret/PRF and fingerprint (UV).
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  step(`virtual authenticator ${authenticatorId} attached`);

  const status = page.locator('#status');
  const dialogs = [];
  // confirm() answers yes; prompt() gets the next queued answer.
  const answers = [];
  page.on('dialog', async (d) => {
    dialogs.push(`${d.type()}: ${d.message()}`);
    await (d.type() === 'prompt' ? d.accept(answers.shift() ?? '') : d.accept());
  });
  const usedKey = () => page.evaluate(() => [...document.querySelectorAll('#slots tr')].find((r) => /in use/.test(r.textContent))?.dataset.slotName);
  const openStorage = () => page.locator('#storage').evaluate((d) => (d.open = true));
  // The toolbar button's activeTab grant is what lets the codes window read its
  // tab's URL; Playwright cannot press that button, so codes.html?tab=… gets a stub.
  await page.addInitScript(() => {
    if (location.pathname.endsWith('/codes.html') && location.search.includes('tab=')) {
      chrome.tabs.get = async (id) => ({ id, url: id === 8 ? await window.siteUrl() : 'https://example.com/' });
      chrome.scripting.executeScript = async ({ func, args }) => [{ result: await window.runInSite(func.toString(), args) }];
      window.close = () => (window.closeCalls = (window.closeCalls ?? 0) + 1);
    }
  });
  // Runs the real fill function in the real page, as scripting.executeScript would.
  let site = null;
  await page.exposeFunction('siteUrl', () => site.url());
  await page.exposeFunction('runInSite', (src, args) => site.evaluate(([f, a]) => eval(`(${f})`)(...a), [src, args]));
  const signCount = async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.reduce((n, c) => n + c.signCount, 0);
  const waitStatus = async (re) => {
    await page.waitForFunction((src) => new RegExp(src).test(document.querySelector('#status')?.textContent ?? ''), re.source);
    return status.textContent();
  };

  // 1. No provider: the vault lives in this browser.
  await page.locator('#v-create').waitFor({ state: 'visible' });
  assert.equal(await page.textContent('#storage-name'), 'This browser');
  assert.equal(await page.locator('#storage').evaluate((d) => d.open), false, 'cloud sync starts collapsed');
  assert.match(await page.textContent('#storage-summary'), /^off/);
  step('fresh install stores the vault in this browser; cloud sync is collapsed and off');

  // 2. Create the vault: enroll a named key (touch 1), confirm recovery code, create (touch 2).
  await page.fill('#create-label', 'Virtual key');
  await page.click('#create-enroll');
  await page.locator('#create-step2').waitFor({ state: 'visible' });
  // Enrolling the same key again is refused by excludeCredentials.
  await page.fill('#create-label', 'Same key again');
  await page.click('#create-enroll');
  assert.match(await waitStatus(/already enrolled/), /already enrolled/);
  assert.equal(await page.locator('#create-keys li').count(), 1);
  const recoveryCode = (await page.textContent('#create-code')).trim();
  assert.match(recoveryCode, /^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);
  await page.fill('#create-confirm', recoveryCode.split('-').pop());
  await page.click('#create-finish');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  assert.equal(await usedKey(), 'Virtual key');
  step('vault created in browser storage with the virtual key, refusing to enroll it twice');

  // 3. Add a code from a QR image and compare it with an independent computation.
  assert.equal(qrExample.text, `otpauth://totp/Example:alice?secret=${SECRET}&issuer=Example`);
  assert.ok(await page.locator('#add-panel').isHidden(), 'add options stay hidden until Add code');
  await page.click('#add-open');
  await page.locator('#add-panel [data-pane="qr-image"]').waitFor({ state: 'visible' });
  await page.setInputFiles('#add-qr', { name: 'qr.png', mimeType: 'image/png', buffer: toPng(rasterize(qrExample.grid)) });
  await waitStatus(/QR code read: Example/);
  assert.equal(await page.inputValue('#add-uri'), qrExample.text);
  assert.equal(await page.inputValue('#add-domains'), 'example.com', 'domain guessed from the issuer');
  await page.click('#add');
  await waitStatus(/Added Example/);
  assert.ok(await page.locator('#add-panel').isHidden(), 'add options close after saving');
  assert.equal(await page.inputValue('#add-uri'), '', 'the secret is cleared');
  const codeButton = page.locator('#codes .code').first();
  assert.equal(await codeButton.textContent(), '••• •••', 'codes on the settings page start hidden');
  await codeButton.click();
  await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('#codes .code')?.textContent ?? ''));
  const shown = (await codeButton.textContent()).replace(' ', '');
  const now = Date.now();
  const expected = [now - 2000, now].map(async (t) => (await totp(base32Decode(SECRET), { timeMs: t })).code);
  assert.ok((await Promise.all(expected)).includes(shown), `code ${shown} must match RFC 6238`);
  step(`code shown (${shown}) matches RFC 6238`);

  // 4. Rename the key; the new name is stored in the vault.
  answers.push('Blue key');
  await page.click('#slots button.rename');
  await waitStatus(/renamed/);
  assert.match(await page.textContent('#slots'), /Blue key/);
  assert.match(await page.locator('#slots .one-browser').getAttribute('title'), /^Works only in Chrome or Edge \(this one\)/, 'without the shared relying party the key is browser-only');
  assert.match(await page.textContent('#keys-access'), /no site access to touchcode\.invalid/);
  step('key renamed');

  // 4b. Site access restored: register the browser-only key for every browser.
  await setSiteAccess('ON_ALL_SITES');
  assert.equal(await hasSharedAccess(), true);
  await page.click('#slots button.share');
  await waitStatus(/now works in Chrome, Edge and Firefox/);
  await page.locator('#slots tr[data-slot-type="fido2-prf"]').nth(1).waitFor();
  const models = await page.locator('#slots tr[data-slot-type="fido2-prf"] code').allTextContents();
  assert.equal(models.length, 2);
  assert.match(models[0], /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  assert.equal(models[0], models[1], 'one key, registered twice, has one model');
  assert.equal(await page.locator('#slots .one-browser').count(), 1, 'only the older entry has the warning');
  assert.equal(await page.locator('#slots button.share').count(), 0, 'no second offer once shared');
  assert.ok(await page.locator('#keys-access').isHidden(), 'no access warning once access is back');
  await page.click('#lock');
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  assert.equal(await page.innerText('.vault-head > div'), 'Vault Locked');
  assert.equal(await page.isVisible('#lock'), false);
  assert.match(await page.textContent('#locked-keys'), /^Keys enrolled in this browser: “Blue key”\.$/);
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  step('with access back, the browser-only key was registered for every browser and unlocks');

  // 5. Export the encrypted vault.
  const [download] = await Promise.all([page.waitForEvent('download'), page.click('#export')]);
  assert.match(download.suggestedFilename(), /^touchcode-vault-[A-Za-z0-9_-]{8}-v4\.json$/);
  const exported = readFileSync(await download.path());
  const exportedText = exported.toString('utf8');
  assert.equal(JSON.parse(exportedText).format, 'touchcode-vault');
  assert.ok(!exportedText.includes(SECRET) && !exportedText.includes('alice'), 'export leaks plaintext');
  step(`exported ${download.suggestedFilename()} (encrypted)`);

  // 6. A pasted token that does not list this extension is refused, saying what to add.
  await page.click('#storage > summary');
  await page.click('[data-provider="homefolder"] details summary');
  await page.fill('#homefolder-manual-tenantOrigin', server.tenantOrigin);
  await page.fill('#homefolder-manual-token', TOKEN);
  await page.click('#homefolder-manual-submit');
  assert.ok((await waitStatus(/Could not reach/)).includes(`chrome-extension://${extId}`));
  // "Open Homefolder" there generates a token that lists this extension, and it works.
  const [tokenPage] = await Promise.all([context.waitForEvent('page'), page.click('#homefolder-manual-open')]);
  await tokenPage.waitForLoadState();
  const request = new URL(tokenPage.url()).searchParams;
  assert.deepEqual([request.get('origins'), request.has('redirect_uri')], [JSON.stringify([`chrome-extension://${extId}`]), false]);
  const generated = (await tokenPage.textContent('body')).trim();
  await tokenPage.close();
  const probe = await page.evaluate(async ([origin, token]) => (await fetch(`${origin}/v1/operations/inspect_token`, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: '{}' })).status, [server.tenantOrigin, generated]);
  assert.equal(probe, 200, 'the generated token works from this extension');
  // Then move the vault to Homefolder through its approval page, accepting the copy.
  await page.fill('#homefolder-approve-baseOrigin', server.tenantOrigin);
  await page.click('#homefolder-approve-submit');
  assert.match(await waitStatus(/Copied vault version/), /Connected.*Copied vault version 4/);
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  assert.equal(await page.textContent('#storage-name'), 'Homefolder');
  assert.match(await page.textContent('#storage-summary'), /on, using Homefolder/);
  assert.ok(dialogs.some((d) => /Copy the vault \(version 4\) to Homefolder/.test(d)));
  assert.ok(server.log.some((l) => l.method === 'OPTIONS' && l.result === 'preflight_ok'), 'browser sent a CORS preflight that the server accepted');
  assert.match(await page.textContent('#locked-keys'), /Blue key/);
  assert.ok(server.log.some((l) => l.result === 'approved'), 'connected through the permission link');
  step('approved on Homefolder through launchWebAuthFlow; vault copied there; CORS preflight answered');

  // 7. Unlock with the security key, then lock and unlock with the recovery code.
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  await page.click('#lock');
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  await page.click('#recovery-unlock summary');
  await page.fill('#unlock-code', recoveryCode);
  await page.click('#unlock-code-btn');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  step('unlocked from Homefolder with the security key and with the recovery code');

  // 8. Importing the earlier export changes nothing: every code is already there.
  await page.setInputFiles('#import-merge', { name: download.suggestedFilename(), mimeType: 'application/json', buffer: exported });
  assert.match(await waitStatus(/already has every code/), /already has every code/);
  step('importing the export into the same vault adds nothing');

  // 9. The codes window takes a touch each time it opens, even while the settings page is unlocked.
  // The virtual key belongs to this tab, so the window is opened here.
  for (const round of [1, 2]) {
    const before = await signCount();
    await page.goto(`chrome-extension://${extId}/codes.html`);
    await page.locator('#codes').waitFor({ state: 'visible' });
    // No site to match here, so no code is shown, or even rendered, until asked for.
    assert.match(await page.textContent('#no-match'), /not a website/);
    assert.equal(await page.locator('.code').count(), 0, 'other codes stay hidden by default');
    await page.click('#show-all');
    await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('#list .code')?.textContent ?? ''));
    assert.equal(await signCount(), before + 1, `opening ${round} used the key once`);
  }
  await page.goto(`chrome-extension://${extId}/vault.html`);
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  step('the codes window asked for the key each time; the settings page stayed unlocked');

  // 10. Fill function: fills on a bound domain, refuses elsewhere.
  site = await context.newPage();
  const html = '<form><input name="user"><input id="otp" name="otp" autocomplete="one-time-code"></form>';
  for (const origin of ['https://id.login.example.com', 'https://www.example.com', 'https://example.com', 'https://login.example.com', 'https://example.com.evil.test', 'http://example.test', 'https://example.com:8443']) {
    await site.route(origin + '/', (r) => r.fulfill({ contentType: 'text/html', body: html }));
  }
  const fillSrc = `(${fillOtpInPage.toString()})`;
  const inject = (domain, origin, auto) => site.evaluate(([src, ...args]) => eval(src)('123456', ...args), [fillSrc, domain, origin, auto]);
  for (const auto of [true, false]) {
    for (const [url, domain, origin] of [
      ['https://login.example.com/', 'example.com', 'https://login.example.com'],
      ['https://example.com.evil.test/', 'example.com', 'https://example.com.evil.test'],
      ['http://example.test/', 'example.test', 'http://example.test'],
      ['https://example.com:8443/', 'example.com', 'https://example.com'],
    ]) {
      await site.goto(url);
      const refused = await inject(domain, origin, auto);
      assert.deepEqual([refused.filled, refused.reason], [false, 'domain_mismatch']);
      assert.equal(await site.inputValue('#otp'), '');
    }
    await site.goto('https://login.example.com/');
    assert.equal((await inject('login.example.com', 'https://login.example.com', auto)).filled, true);
    assert.equal(await site.inputValue('#otp'), '123456');
  }
  step('manual and automatic fill require an explicitly bound HTTPS host and unchanged origin');

  // 11. What the server stored: immutable, append-only, no plaintext.
  const files = [...server.files.entries()];
  assert.deepEqual(files.map(([k]) => k), ['secrets/totp/vault.0000000004.bin']);
  assert.ok(files.every(([, f]) => f.final), 'all versions are Final');
  for (const [name, f] of files) {
    const text = new TextDecoder().decode(f.bytes);
    assert.ok(!text.includes(SECRET) && !text.includes('Example') && !text.includes('alice') && !text.includes('example.com'), `${name} leaks plaintext`);
  }
  assert.ok(!server.log.some((l) => l.result === 'unauthorized' && l.path !== '/favicon.ico'), 'every request carried the token');
  step(`server holds ${files.length} immutable encrypted version(s), no plaintext`);

  // 11b. Revoking in the cloud, where Touchcode can't delete the older files: it says which ones to delete.
  await page.locator('#slots tr', { has: page.locator('.one-browser') }).locator('button.revoke').click();
  assert.match(await waitStatus(/was revoked/), /delete them yourself.*folder secrets\/totp\), every file numbered below vault\.0000000005\.bin/);
  assert.match(dialogs.at(-1), /^confirm: Revoke “Blue key”/, 'no offer to delete');
  assert.ok(server.files.has('secrets/totp/vault.0000000005.bin') && server.files.has('secrets/totp/vault.0000000004.bin'));
  assert.equal(await page.locator('#slots tr[data-slot-type="fido2-prf"]').count(), 1);
  step('revoked in Homefolder; the older files are named for deleting by hand');

  // 12. A code from the webcam in Homefolder, then back to browser storage, taking the newer version along.
  // The domain guess follows the link as it is typed, and stops once the domains are edited.
  await page.click('#add-open');
  await page.click('#add-panel [data-method="uri"]');
  await page.fill('#add-uri', qrSecond.text.replace('issuer=Second', 'issuer=Sec'));
  assert.equal(await page.inputValue('#add-domains'), 'sec.com');
  await page.fill('#add-uri', qrSecond.text);
  assert.equal(await page.inputValue('#add-domains'), 'second.com');
  await page.fill('#add-domains', 'mine.example');
  await page.fill('#add-uri', qrSecond.text.replace('issuer=Second', 'issuer=Other'));
  assert.equal(await page.inputValue('#add-domains'), 'mine.example', 'an edited domain is kept');
  await page.click('#add-cancel');
  await page.click('#add-open');
  await page.click('#add-panel [data-method="webcam"]');
  await waitStatus(/QR code read: Second/);
  assert.equal(await page.inputValue('#add-uri'), qrSecond.text);
  assert.ok(await page.locator('#cam-video').isHidden(), 'the camera stops after a read');
  await page.fill('#add-domains', 'second.example');
  await page.click('#add');
  await waitStatus(/Added Second/);
  await openStorage();
  assert.ok(server.files.has('secrets/totp/vault.0000000006.bin'));
  await page.click('#storage-disconnect');
  assert.match(await waitStatus(/Copied vault version|not copied/), /Copied vault version 6/);
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  assert.equal(await page.textContent('#storage-name'), 'This browser');
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#codes .code-row').count(), 2);
  const codeTexts = () => page.locator('#codes .code').allTextContents();
  assert.deepEqual(await codeTexts(), ['••• •••', '••• •••'], 'hidden again after unlocking');
  await page.click('#toggle-codes');
  await page.waitForFunction(() => [...document.querySelectorAll('#codes .code')].every((c) => /^\d{3} \d{3}$/.test(c.textContent)));
  await page.click('#toggle-codes');
  assert.deepEqual(await codeTexts(), ['••• •••', '••• •••'], 'Hide all codes hides them again');
  step('code added from the webcam; moved back to browser storage with the newer version from Homefolder');

  // 12b. On a site with codes, the others are left out of memory until another touch.
  // The page has no field for the code, only a focused one for something else.
  const siteForm = async (body) => {
    await site.goto('https://example.com/');
    await site.evaluate((h) => (document.body.innerHTML = h), body);
  };
  const promo = '<input id="promo" name="promo-code" autofocus>';
  {
    await siteForm(promo);
    await site.focus('#promo');
    const before = await signCount();
    await page.goto(`chrome-extension://${extId}/codes.html?tab=7`);
    await page.locator('#matches .code').first().waitFor();
    assert.equal(await page.locator('#matches .code').count(), 1, 'only the example.com code shown');
    assert.match(await page.textContent('#matches'), /For example\.com/);
    assert.equal(await page.locator('#matches button.primary', { hasText: 'Fill' }).count(), 1);
    await page.waitForFunction(() => document.activeElement?.textContent === 'Fill');
    assert.match(await status.textContent(), /nothing was filled/);
    assert.equal(await site.inputValue('#promo'), '', 'the code is not typed into an unrelated field');
    assert.equal(await page.evaluate(() => window.closeCalls), undefined);
    assert.equal(await page.textContent('#show-all'), 'Show other codes (1) · unlock again');
    assert.equal(await page.locator('#list .code').count(), 0);
    assert.equal(await signCount(), before + 1);
    await page.click('#show-all');
    await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('#list .code')?.textContent ?? ''));
    assert.equal(await page.locator('#list .code').count(), 1);
    assert.equal(await signCount(), before + 2, 'showing the other codes took another touch');
  }
  await page.goto(`chrome-extension://${extId}/vault.html`);
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  step('on a site with codes, the codes window keeps only those; the others took another touch');

  // 12c. Autofill: on by default, off per domain, and never when it is unclear which field to use.
  const exampleCode = async () => (await totp(base32Decode(SECRET), {})).code;
  const openCodes = () => page.goto(`chrome-extension://${extId}/codes.html?tab=7`);
  const otp = '<input id="user" value="alice"><input id="otp" name="totp">';
  // The original tab was example.com, but the injection now sees a different port.
  await site.goto('https://example.com:8443/');
  await openCodes();
  await waitStatus(/page changed/);
  assert.equal(await site.inputValue('#otp'), '');
  assert.equal(await page.evaluate(() => window.closeCalls), undefined);
  await siteForm(promo + otp);
  await site.focus('#promo');
  await openCodes();
  await page.waitForFunction(() => window.closeCalls === 1);
  assert.equal(await site.inputValue('#otp'), await exampleCode());
  assert.deepEqual([await site.inputValue('#promo'), await site.inputValue('#user')], ['', 'alice']);
  assert.equal(await page.locator('.code').count(), 0, 'the code was never shown');
  await siteForm(Array.from({ length: 6 }, () => '<input class="d" maxlength="1">').join(''));
  await openCodes();
  await page.waitForFunction(() => window.closeCalls === 1);
  assert.equal((await site.locator('.d').evaluateAll((els) => els.map((e) => e.value))).join(''), await exampleCode());
  const unrelated = '<form>' + '<input maxlength="1">'.repeat(3) + '</form>';
  await siteForm(unrelated + unrelated);
  await site.locator('input').first().focus();
  await openCodes();
  await waitStatus(/nothing was filled/);
  await page.click('#matches button.primary');
  await waitStatus(/No code field found/);
  assert.ok(await site.locator('input').evaluateAll((inputs) => inputs.every((el) => !el.value)));
  await siteForm(unrelated + unrelated + '<input id="real" autocomplete="one-time-code">');
  await openCodes();
  await page.waitForFunction(() => window.closeCalls === 1);
  assert.match(await site.inputValue('#real'), /^\d{6}$/);
  assert.ok(await site.locator('form input').evaluateAll((inputs) => inputs.every((el) => !el.value)));
  for (const field of ['name="sms_code"', 'id="verifyCode"', 'class="input--passcode"', 'placeholder="Enter code"', 'autocomplete="one-time-code"']) {
    await siteForm(`${promo}<input data-t ${field}>`);
    await openCodes();
    await page.waitForFunction(() => window.closeCalls === 1, undefined, { timeout: 5000 }).catch(() => assert.fail(`not recognized: ${field}`));
    assert.equal(await site.inputValue('[data-t]'), await exampleCode(), field);
  }
  for (const field of ['name="zip_code"', 'id="couponCode"', 'type="search" name="code"', 'name="code" value="taken"', 'name="q"']) {
    await siteForm(`<input data-t ${field}>`);
    const before = await site.inputValue('[data-t]');
    await openCodes();
    await waitStatus(/nothing was filled/);
    assert.equal(await site.inputValue('[data-t]'), before, `left alone: ${field}`);
  }
  await siteForm(`${otp}<input name="sms_code">`);
  await openCodes();
  await waitStatus(/nothing was filled/);
  assert.equal(await site.inputValue('#otp'), '', 'two candidate fields: left to the person');

  await page.goto(`chrome-extension://${extId}/vault.html`);
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  const exampleRow = page.locator('#codes .code-row', { hasText: 'example.com' });
  await exampleRow.getByRole('button', { name: 'Domains' }).click();
  assert.equal(await page.locator('#domains-rows .domain-row').count(), 1);
  assert.equal(await page.isChecked('#domains-rows [type=checkbox]'), true, 'on by default');
  await page.uncheck('#domains-rows [type=checkbox]');
  await page.click('#domains-more');
  const extra = page.locator('#domains-rows .domain-row').nth(1).locator('input').first();
  await extra.fill('nodots');
  await page.click('#domains-save');
  await page.locator('#domains-error').waitFor({ state: 'visible' });
  assert.match(await page.textContent('#domains-error'), /at least two labels/);
  await extra.fill('https://Login.Example.com/login');
  await page.click('#domains-save');
  await waitStatus(/Domains saved/);
  assert.equal(await page.locator('#domains-dialog').isVisible(), false);
  assert.match(await exampleRow.textContent(), /example\.com \(autofill off\), login\.example\.com/);

  await siteForm(otp);
  await openCodes();
  await page.waitForFunction(() => document.activeElement?.textContent === 'Fill');
  assert.equal(await status.isVisible(), false);
  assert.equal(await site.inputValue('#otp'), '', 'autofill is off for example.com');
  // Even a second allowed hostname cannot receive a code intended for the first.
  await site.goto('https://login.example.com/');
  await page.click('#matches button.primary');
  await waitStatus(/page changed/);
  assert.equal(await site.inputValue('#otp'), '');
  await siteForm(otp);
  // The Fill button is rebuilt for each new code; Enter must keep working.
  const oldCode = await page.textContent('#matches .code');
  await page.waitForFunction((c) => document.querySelector('#matches .code').textContent !== c, oldCode, { timeout: 35_000 });
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'Fill', 'focus survives a new code');
  await page.click('#matches button.primary');
  await page.waitForFunction(() => window.closeCalls === 1);
  assert.equal(await site.inputValue('#otp'), await exampleCode());
  await page.goto(`chrome-extension://${extId}/vault.html`);
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  step('autofill fills and closes, skips unclear pages, and can be turned off per domain');

  // 12d. Suggest a child hostname only on a missing exact match. The
  // settings vault stays locked throughout, including after a successful save.
  await page.click('#lock');
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  const openOnSite = () => page.goto(`chrome-extension://${extId}/codes.html?tab=8`);
  await site.goto('https://www.example.com/');
  await openOnSite();
  await page.locator('#add-host').waitFor();
  assert.equal(await page.textContent('#new-host'), 'www.example.com');
  assert.match(await page.textContent('#host-choices'), /Example.*example\.com.*Add for manual fill/);
  assert.equal(await site.inputValue('#otp'), '');
  await page.click('#skip-host');
  await page.locator('#no-match').waitFor();
  assert.equal(await page.locator('#matches button').count(), 0);
  await openOnSite();
  await page.locator('#add-host').waitFor();
  await site.goto('https://login.example.com/');
  await page.click('#host-choices button');
  await waitStatus(/page changed/);
  assert.equal(await site.inputValue('#otp'), '');
  await site.goto('https://www.example.com/');
  await openOnSite();
  await page.click('#host-choices button');
  await page.locator('#matches button.primary').waitFor();
  assert.equal(await site.inputValue('#otp'), '', 'inherits manual fill from example.com');
  assert.equal(await page.evaluate(async () => !!(await chrome.storage.session.get('tc.session'))['tc.session']), false);
  await page.click('#show-all');
  await page.locator('#list .code').waitFor();
  await openOnSite();
  await page.locator('#matches button.primary').waitFor();
  assert.ok(await page.locator('#add-host').isHidden(), 'saved binding skips the prompt');
  await page.click('#matches button.primary');
  await page.waitForFunction(() => window.closeCalls === 1);
  assert.match(await site.inputValue('#otp'), /^\d{6}$/);
  // The closer login.example.com binding has autofill on. Only a
  // confirmed save allows the code to be sent, using the original touch.
  await site.goto('https://id.login.example.com/');
  const beforeApproval = await signCount();
  await openOnSite();
  await page.locator('#add-host').waitFor();
  assert.equal(await site.inputValue('#otp'), '');
  assert.equal(await page.locator('#host-choices button').count(), 1);
  await page.getByRole('button', { name: 'Add and autofill' }).click();
  await page.waitForFunction(() => window.closeCalls === 1);
  assert.match(await site.inputValue('#otp'), /^\d{6}$/);
  assert.equal(await signCount(), beforeApproval + 1);
  await page.goto(`chrome-extension://${extId}/vault.html`);
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  assert.match(await exampleRow.textContent(), /www\.example\.com \(autofill off\)/);
  step('adding a subdomain needs confirmation, respects navigation and saves only the exact host');

  // 13. SSH key backup: only the public key goes in; age and the private key get the code back out.
  const sshDir = mkdtempSync(join(tmpdir(), 'touchcode-e2e-ssh-'));
  try {
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'e2e@test', '-f', join(sshDir, 'id')]);
    await page.click('#ssh-add summary');
    await page.fill('#ssh-key', readFileSync(join(sshDir, 'id.pub'), 'utf8'));
    await page.click('#add-ssh');
    await waitStatus(/Added SSH key backup “e2e@test”/);
    assert.match(await page.textContent('#slots'), /SSH key backup/);
    await page.click('#lock');
    await page.locator('#v-locked').waitFor({ state: 'visible' });
    await page.locator('#ssh-unlock').evaluate((d) => (d.open = true));
    const [ageFile] = await Promise.all([page.waitForEvent('download'), page.click('#ssh-backups .ssh-download')]);
    assert.equal(ageFile.suggestedFilename(), 'touchcode-ssh-backup-e2e-test.age');
    let sshCode;
    try {
      sshCode = execFileSync('age', ['-d', '-i', join(sshDir, 'id'), await ageFile.path()], { encoding: 'utf8' }).trim();
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
      step('age CLI not installed: skipping SSH backup unlock');
    }
    if (sshCode) {
      await page.locator('#recovery-unlock').evaluate((d) => (d.open = true));
      await page.fill('#unlock-code', sshCode);
      await page.click('#unlock-code-btn');
      await page.locator('#v-unlocked').waitFor({ state: 'visible' });
      assert.equal(await usedKey(), 'e2e@test');
      step('SSH key backup added; age decrypted its code, which unlocked the vault');
    }
  } finally {
    rmSync(sshDir, { recursive: true, force: true });
  }

  // 14. Bulk import from a LastPass Authenticator export, with a review step.
  if (!(await page.locator('#v-unlocked').isVisible())) {
    await page.click('#unlock-key');
    await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  }
  const lpAccount = (a) => ({ accountID: a.issuerName, originalIssuerName: a.issuerName, userName: 'me', originalUserName: 'me', pushNotification: false, timeStep: 30, digits: 6, creationTimestamp: 1, isFavorite: false, algorithm: 'SHA1', folderData: null, backupInfo: null, ...a });
  const lastPass = {
    deviceId: 'd', deviceSecret: 's', localDeviceId: 'l', deviceName: 'Phone', version: 1, folders: [],
    accounts: [
      lpAccount({ issuerName: 'Example', secret: SECRET }),
      lpAccount({ issuerName: 'Bank', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' }),
      lpAccount({ issuerName: 'Forum', secret: 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U' }),
      lpAccount({ issuerName: 'LastPass', secret: '', pushNotification: true }),
    ],
  };
  assert.ok(await page.locator('#bulk-panel').isHidden());
  await page.click('#bulk-open');
  await page.setInputFiles('#bulk-file', { name: 'lastpass_authenticator_export.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(lastPass)) });
  await page.locator('#bulk-review').waitFor({ state: 'visible' });
  assert.match(await page.textContent('#bulk-summary'), /LastPass Authenticator: 3 code\(s\) found, 1 already in this vault, 1 skipped/);
  assert.equal(await page.locator('#bulk-rows tr').count(), 3);
  assert.ok(await page.locator('#bulk-rows tr:nth-child(1) input[type=checkbox]').isDisabled(), 'the code already in the vault cannot be picked');
  await page.fill('#bulk-rows tr:nth-child(2) input:not([type=checkbox])', 'bank.example');
  assert.equal(await page.inputValue('#bulk-rows tr:nth-child(3) input:not([type=checkbox])'), 'forum.com', 'domain guessed from the name');
  await page.fill('#bulk-rows tr:nth-child(3) input:not([type=checkbox])', '');
  await page.click('#bulk-save');
  assert.match(await waitStatus(/Imported 2 code/), /1 have no domains/);
  assert.equal(await page.locator('#codes .code-row').count(), 4);
  assert.match(await page.textContent('#codes'), /bank\.example/);
  assert.ok(await page.locator('#bulk-panel').isHidden(), 'bulk import closes after saving');
  step('bulk import from LastPass Authenticator: 2 new codes, the duplicate and the push-only account skipped');

  // 15. A second key while the first stays connected. When the first one answers
  // the second touch, the browser ends the request; the new key can be finished.
  const presence = (id, enabled) => cdp.send('WebAuthn.setAutomaticPresenceSimulation', { authenticatorId: id, enabled });
  const { authenticatorId: spareId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  const spareCredentials = async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId: spareId })).credentials;
  // Most real keys give no PRF output while registering, unlike this virtual one.
  await page.evaluate(() => {
    const create = navigator.credentials.create.bind(navigator.credentials);
    window.restoreCreate = () => (navigator.credentials.create = create);
    navigator.credentials.create = (options) => {
      options.publicKey.extensions = { prf: {} };
      return create(options);
    };
    // Holds the second touch until the test has switched which key answers.
    const get = navigator.credentials.get.bind(navigator.credentials);
    const gate = new Promise((resolve) => (window.openGate = resolve));
    navigator.credentials.get = async (options) => {
      await gate;
      return get(options);
    };
  });
  await presence(authenticatorId, false);
  await page.bringToFront(); // Chromium refuses to register keys in a background tab
  await page.fill('#newkey-label', 'Spare key');
  await page.click('#add-key');
  await waitStatus(/“Spare key” is registered. Touch it once more/);
  await presence(spareId, false);
  await presence(authenticatorId, true);
  await page.evaluate(() => window.openGate());
  await page.locator('#key-unfinished').waitFor({ state: 'visible' });
  assert.match(await waitStatus(/did not answer/), /“Spare key” is registered/);
  assert.doesNotMatch(await page.textContent('#slots'), /Spare key/);
  await presence(authenticatorId, false);
  await presence(spareId, true);
  await page.click('#key-finish');
  await waitStatus(/Added key “Spare key”/);
  assert.equal(await page.locator('#key-unfinished').isVisible(), false);
  assert.equal((await spareCredentials()).length, 1, 'finishing did not register the key again');
  await page.click('#lock');
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  assert.equal(await usedKey(), 'Spare key');
  step('second key added with the first still connected, finishing after the wrong key answered');

  // A key that gives its PRF output while registering needs one touch only.
  await page.evaluate(() => window.restoreCreate());
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: spareId });
  const { authenticatorId: thirdId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  let asserted = 0;
  const count = () => (asserted += 1);
  cdp.on('WebAuthn.credentialAsserted', count);
  await page.fill('#newkey-label', 'Third key');
  await page.click('#add-key');
  await waitStatus(/Added key “Third key”/);
  assert.equal(asserted, 0, 'no second touch');
  await page.click('#lock');
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  assert.equal(await usedKey(), 'Third key');
  step('a key that gives its PRF output while registering is added with one touch, and unlocks');

  // 16. Revoking a key while another one is away (its presence is off): no touch, and that one still unlocks.
  const slotRow = (name) => page.locator(`#slots tr[data-slot-name="${name}"]`);
  const relockAndUnlock = async () => {
    await page.click('#lock');
    await page.locator('#v-locked').waitFor({ state: 'visible' });
    await page.click('#unlock-key');
    await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  };
  asserted = 0;
  await slotRow('Spare key').locator('button.revoke').click();
  await waitStatus(/“Spare key” was revoked\. Older versions in this browser were deleted/);
  assert.equal(asserted, 0, 'revoking takes no touch');
  assert.match(dialogs.at(-2), /Everything else that opens it keeps working/);
  assert.match(dialogs.at(-1), /Delete the \d+ older version/);
  assert.equal(await slotRow('Spare key').count(), 0);
  assert.equal(await usedKey(), 'Third key', 'still unlocked');
  await presence(thirdId, false);
  await presence(authenticatorId, true);
  await relockAndUnlock();
  assert.equal(await usedKey(), 'Blue key');
  assert.equal(await page.locator('#codes .code-row').count(), 4);
  step('one key revoked without a touch; the key that was away still unlocks');

  // 17. Replacing the recovery code.
  await page.click('#new-recovery');
  await waitStatus(/Recovery code replaced/);
  const newCode = (await page.textContent('#new-recovery-code')).trim();
  await page.click('#toggle-codes');
  await page.waitForFunction(() => document.querySelectorAll('#codes [data-code]').length === 4);
  await page.click('#lock');
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#codes .code').count(), 0);
  assert.equal(await page.textContent('#new-recovery-code'), '');
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  assert.ok(await page.locator('#new-recovery-box').isHidden());
  await page.click('#lock');
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  await page.locator('#recovery-unlock').evaluate((d) => (d.open = true));
  await page.fill('#unlock-code', recoveryCode);
  await page.click('#unlock-code-btn');
  await waitStatus(/does not match/);
  await page.fill('#unlock-code', newCode);
  await page.click('#unlock-code-btn');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  step('recovery code replaced: the old one is refused, the new one and the key unlock');

  // The old session must stay locked when the new provider fails its check.
  await page.click('#toggle-codes');
  await page.waitForSelector('#codes [data-code]');
  await openStorage();
  await page.fill('#homefolder-approve-baseOrigin', server.tenantOrigin);
  // Cancelling approval happens before a switch starts. It must leave the
  // original session and its page in agreement.
  await page.evaluate(() => {
    const launch = chrome.identity.launchWebAuthFlow;
    chrome.identity.launchWebAuthFlow = async () => {
      chrome.identity.launchWebAuthFlow = launch;
      throw new Error('approval interrupted');
    };
  });
  await page.click('#homefolder-approve-submit');
  await waitStatus(/approval interrupted/);
  assert.ok(await page.isVisible('#v-unlocked'));
  assert.ok(await page.evaluate(async () => !!(await chrome.storage.session.get('tc.session'))['tc.session']));
  assert.equal(await page.textContent('#storage-name'), 'This browser');

  // Once the switch starts, both a token with insufficient permissions and
  // a lost connection leave the original configuration locked.
  await page.route('**/v1/operations/inspect_token', (route) => route.fulfill({ json: { permissions: ['list', 'read'] } }));
  await page.click('#homefolder-approve-submit');
  await waitStatus(/missing permissions/);
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#codes .code').count(), 0);
  assert.equal(await page.textContent('#storage-name'), 'This browser');
  await page.unroute('**/v1/operations/inspect_token');
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  await page.click('#toggle-codes');
  await page.waitForSelector('#codes [data-code]');
  await openStorage();
  await page.route('**/v1/operations/inspect_token', (route) => route.abort());
  await page.click('#homefolder-approve-submit');
  await waitStatus(/Could not reach/);
  await page.locator('#v-locked').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#codes .code').count(), 0);
  assert.equal(await page.textContent('#storage-name'), 'This browser');
  assert.equal(await page.evaluate(async () => !!(await chrome.storage.session.get('tc.session'))['tc.session']), false);
  await page.unroute('**/v1/operations/inspect_token');
  step('provider failure keeps the original storage and clears the unlocked page');

  // Force an alarm failure and an image decode that finishes after expiry.
  await page.evaluate(() => {
    chrome.alarms.create = async () => { throw new Error('test alarm unavailable'); };
    const create = window.createImageBitmap.bind(window);
    window.createImageBitmap = async (...args) => {
      await new Promise((resolve) => { window.resumeScan = resolve; });
      const bitmap = await create(...args);
      const close = bitmap.close.bind(bitmap);
      bitmap.close = () => { close(); window.scanFinished = true; };
      return bitmap;
    };
  });
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  await page.click('#toggle-codes');
  await page.waitForSelector('#codes [data-code]');
  await page.click('#add-open');
  await page.click('#add-panel [data-method="qr-image"]');
  await page.setInputFiles('#add-qr', { name: 'qr.png', mimeType: 'image/png', buffer: toPng(rasterize(qrExample.grid)) });
  await page.waitForFunction(() => !!window.resumeScan);
  await page.evaluate(async () => {
    const item = (await chrome.storage.session.get('tc.session'))['tc.session'];
    await chrome.storage.session.set({ 'tc.session': { ...item, unlockedUntil: Date.now() + 100 } });
  });
  await page.locator('#v-locked').waitFor({ state: 'visible', timeout: 5000 });
  assert.equal(await page.locator('#codes .code').count(), 0);
  await page.evaluate(() => window.resumeScan());
  await page.waitForFunction(() => window.scanFinished);
  await page.click('#unlock-key');
  await page.locator('#v-unlocked').waitFor({ state: 'visible' });
  assert.equal(await page.inputValue('#add-uri'), '');
  // Simulate waking after the deadline before the scheduled callback runs.
  await page.evaluate(() => {
    const now = Date.now();
    Date.now = () => now + 3600_000;
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.locator('#v-locked').waitFor({ state: 'visible', timeout: 5000 });
  assert.equal(await page.locator('#codes .code').count(), 0);
  step('the page enforces expiry without an alarm, discards late QR results and locks after wake');

  step('ALL E2E CHECKS PASSED');
} catch (err) {
  failed = true;
  console.error('[e2e] FAILED:', err);
  if (!verbose) console.error('[e2e] server log:', JSON.stringify(server.log.slice(-15), null, 1));
} finally {
  await context.close();
  http.close();
  rmSync(userDataDir, { recursive: true, force: true });
  rmSync(mediaDir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
