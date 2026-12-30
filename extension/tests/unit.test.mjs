import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes as nodeRandom } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { ext, setExtForTests } from '../src/lib/ext.js';
import { setLogLevel } from '../src/lib/log.js';
import { hotp, totp } from '../src/lib/totp.js';
import { base32Decode, base32Encode } from '../src/lib/base32.js';
import { parseOtpauthUri, newEntry, validateEntry } from '../src/lib/otpauth.js';
import { normalizeDomain, hostnameMatches, eligibleTabHostname, suggestDomain, selectForSite, subdomainChoices, autofillDomain } from '../src/lib/domain.js';
import { fromBase64Url, toBase64Url, utf8 } from '../src/lib/bytes.js';
import * as fmt from '../src/lib/vault-format.js';
import { HomefolderClient, buildPermissionRequestUrl, parseRedirectResult, encodeFolderPath, validateOrigin } from '../src/providers/homefolder/client.js';
import { homefolder } from '../src/providers/homefolder/index.js';
import { local, LOCAL_KEEP_VERSIONS } from '../src/providers/local.js';
import { PROVIDERS, getProvider } from '../src/providers/index.js';
import { BackendConflictError } from '../src/providers/errors.js';
import { VaultService, RollbackError, UnreadableVersionError, ForeignVaultError, VaultRekeyedError, parseVaultFile, exportFilename } from '../src/lib/vault-service.js';
import * as store from '../src/lib/store.js';
import { parseAuthenticatorExport } from '../src/lib/importers/index.js';
import { FakeHomefolder, fakeExt } from './fake-homefolder.mjs';

setLogLevel(process.env.TC_LOG ?? 'warn');

// ---------------------------------------------------------------- TOTP

test('RFC 6238 test vectors', async () => {
  const sha1 = utf8('12345678901234567890');
  const sha256 = utf8('12345678901234567890123456789012');
  const sha512 = utf8('1234567890123456789012345678901234567890123456789012345678901234');
  const cases = [
    [59, '94287082', '46119246', '90693936'],
    [1111111109, '07081804', '68084774', '25091201'],
    [1234567890, '89005924', '91819424', '93441116'],
    [20000000000, '65353130', '77737706', '47863826'],
  ];
  for (const [t, c1, c256, c512] of cases) {
    assert.equal((await totp(sha1, { timeMs: t * 1000, digits: 8 })).code, c1);
    assert.equal((await totp(sha256, { timeMs: t * 1000, digits: 8, algorithm: 'SHA256' })).code, c256);
    assert.equal((await totp(sha512, { timeMs: t * 1000, digits: 8, algorithm: 'SHA512' })).code, c512);
  }
});

test('RFC 4226 HOTP vectors', async () => {
  const expected = ['755224', '287082', '359152', '969429', '338314'];
  for (let i = 0; i < expected.length; i++) assert.equal(await hotp(utf8('12345678901234567890'), i), expected[i]);
});

test('base32 round trip and validation', () => {
  const bytes = new Uint8Array(nodeRandom(20));
  assert.deepEqual(base32Decode(base32Encode(bytes)), bytes);
  assert.deepEqual(base32Decode('jbsw y3dp-ehpk 3pxp'), base32Decode('JBSWY3DPEHPK3PXP'));
  assert.throws(() => base32Decode('ABC1'), /invalid base32/);
});

test('otpauth URI parsing', () => {
  const p = parseOtpauthUri('otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30');
  assert.equal(p.issuer, 'GitHub');
  assert.equal(p.account, 'alice@example.com');
  assert.equal(p.secret, 'JBSWY3DPEHPK3PXP');
  assert.throws(() => parseOtpauthUri('otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP&counter=1'), /only TOTP/);
  assert.throws(() => parseOtpauthUri('otpauth://totp/X?secret=JBSW'), /shorter than 80 bits/);
  // 26-char secrets (16 bytes + 2 stray bits) are common and must be accepted.
  assert.equal(parseOtpauthUri('otpauth://totp/X?secret=JBSWY3DPEHPK3PXPJBSWY3DPEZ').secret.length, 26);
  const e = newEntry({ ...p, domains: ['https://GitHub.com/login'] });
  assert.deepEqual(e.domains, ['github.com']);
});

test('domain binding', () => {
  assert.equal(normalizeDomain(' Example.COM. '), 'example.com');
  assert.ok(hostnameMatches('GitHub.COM.', 'github.com'));
  assert.ok(!hostnameMatches('login.github.com', 'github.com'));
  assert.ok(!hostnameMatches('bank.co.uk', 'co.uk'));
  assert.throws(() => normalizeDomain('*.github.com'), /invalid label/);
  assert.throws(() => normalizeDomain('http://github.com'), /HTTPS/);
  assert.throws(() => normalizeDomain('https://github.com@elsewhere.test'), /credentials/);
  assert.equal(eligibleTabHostname('http://localhost/'), null);
  assert.equal(eligibleTabHostname('http://127.0.0.1/'), null);
  assert.ok(!hostnameMatches('evilgithub.com', 'github.com'));
  assert.ok(!hostnameMatches('github.com.evil.io', 'github.com'));
  assert.throws(() => normalizeDomain('localhost'), /two labels/);
  assert.equal(eligibleTabHostname('http://github.com/'), null);
  assert.equal(eligibleTabHostname('https://github.com/x'), 'github.com');
});

// ---------------------------------------------------------------- vault format

async function sampleVault() {
  const vaultId = toBase64Url(new Uint8Array(nodeRandom(16)));
  const dekRaw = new Uint8Array(nodeRandom(32));
  const recovery = fmt.newRecoveryCode();
  const slot = await fmt.makeSlot({ vaultId, base: { type: 'recovery-code', label: 'Recovery code' }, secret: recovery.bytes, dekRaw });
  const header = { format: fmt.FORMAT, format_version: 1, vault_id: vaultId, version: 1, created_at: new Date().toISOString(), slots: [slot] };
  const payload = { vault_id: vaultId, version: 1, entries: [newEntry({ issuer: 'X', account: 'a', secret: 'JBSWY3DPEHPK3PXP', domains: ['x.com'] })] };
  const envelope = await fmt.sealEnvelope({ header, dekRaw, payload });
  return { vaultId, dekRaw, recovery, slot, envelope };
}

test('vault seal/open round trip, padding and serialization', async () => {
  const { envelope, dekRaw } = await sampleVault();
  const bytes = fmt.serializeEnvelope(envelope);
  const parsed = fmt.parseEnvelope(bytes);
  const payload = await fmt.openEnvelope(parsed, dekRaw);
  assert.equal(payload.entries.length, 1);
  assert.equal(fromBase64Url(envelope.payload.ct).length % 1024, 16); // padded plaintext + GCM tag
  // A server that returns parsed JSON instead of bytes still works.
  assert.equal((await fmt.openEnvelope(fmt.parseEnvelope(JSON.parse(new TextDecoder().decode(bytes))), dekRaw)).entries.length, 1);
});

test('header tampering breaks authentication', async () => {
  const { envelope, dekRaw } = await sampleVault();
  const tampered = structuredClone(envelope);
  tampered.slots[0].label = 'evil';
  await assert.rejects(fmt.openEnvelope(tampered, dekRaw), /Authentication failed/);
  const bumped = structuredClone(envelope);
  bumped.version = 2;
  await assert.rejects(fmt.openEnvelope(bumped, dekRaw), /Authentication failed/);
});

test('recovery code unwraps the data key; a wrong code does not', async () => {
  const { vaultId, dekRaw, recovery, slot } = await sampleVault();
  const out = await fmt.unwrapDek({ vaultId, slot, secret: fmt.parseRecoveryCode(recovery.code.toLowerCase()) });
  assert.deepEqual(out, dekRaw);
  await assert.rejects(fmt.unwrapDek({ vaultId, slot, secret: fmt.newRecoveryCode().bytes }), /Authentication failed/);
  // Slot moved to another vault id must not unwrap.
  await assert.rejects(fmt.unwrapDek({ vaultId: toBase64Url(new Uint8Array(16)), slot, secret: recovery.bytes }), /Authentication failed/);
});

test('filenames', () => {
  assert.equal(fmt.filenameForVersion(42), 'vault.0000000042.bin');
  assert.equal(fmt.versionFromFilename('vault.0000000042.bin'), 42);
  assert.equal(fmt.versionFromFilename('vault.42.bin'), null);
});

// ---------------------------------------------------------------- homefolder client

test('permission link uses RFC 9396 authorization_details, and redirect parsing', () => {
  const url = new URL(buildPermissionRequestUrl({ baseOrigin: 'https://homefolder.ai', name: 'Touchcode (Chrome)', folder: 'secrets/totp', origin: 'chrome-extension://abcdefghijklmnopabcdefghijklmnop', redirectUri: 'https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/', state: 'x'.repeat(20) }));
  assert.equal(url.pathname, '/dashboard/permissions/request');
  assert.deepEqual([...url.searchParams.keys()].sort(), ['authorization_details', 'name', 'origins', 'redirect_uri', 'state']);
  assert.equal(url.searchParams.get('name'), 'Touchcode (Chrome)');
  assert.deepEqual(JSON.parse(url.searchParams.get('authorization_details')), [{ type: 'homefolder_folder', folder: 'secrets/totp', actions: ['list', 'read', 'create'] }]);
  assert.equal(url.searchParams.get('redirect_uri'), 'https://abcdefghijklmnopabcdefghijklmnop.chromiumapp.org/');
  assert.equal(url.searchParams.get('state'), 'x'.repeat(20));
  assert.ok(!url.search.includes('template.'), 'the old base64 template scheme is gone');
  // A plain link (no extension hand-off) carries only name and authorization_details.
  const plain = new URL(buildPermissionRequestUrl({ baseOrigin: 'https://homefolder.ai', name: 'X', folder: 'a/b' }));
  assert.deepEqual([...plain.searchParams.keys()].sort(), ['authorization_details', 'name']);
  assert.deepEqual(JSON.parse(url.searchParams.get('origins')), ['chrome-extension://abcdefghijklmnopabcdefghijklmnop']);
  assert.throws(() => buildPermissionRequestUrl({ baseOrigin: 'https://homefolder.ai', name: 'X', folder: 'a/b', redirectUri: 'https://x.chromiumapp.org/', state: 'x'.repeat(20) }), /origins/);

  const ok = parseRedirectResult(`https://id.chromiumapp.org/#token=secret-token-123&tenant_origin=${encodeURIComponent('https://me.homefolder.ai')}&state=${'x'.repeat(20)}&expires_at=`, 'x'.repeat(20));
  assert.equal(ok.tenantOrigin, 'https://me.homefolder.ai');
  assert.equal(ok.expiresAt, null);
  assert.throws(() => parseRedirectResult('https://id.chromiumapp.org/#token=abcdefghi&state=other', 'x'.repeat(20)), /state mismatch/);
  assert.throws(() => parseRedirectResult(`https://id.chromiumapp.org/#error=access_denied&state=${'x'.repeat(20)}`, 'x'.repeat(20)), /declined/);
  assert.throws(() => validateOrigin('https://me.homefolder.ai/'), /no path/);
  assert.throws(() => validateOrigin('http://me.homefolder.ai'), /https/);
  assert.equal(encodeFolderPath('secrets/totp vault'), 'secrets/totp%20vault');
  assert.throws(() => encodeFolderPath('secrets/../x'), /reserved/);
});

// ---------------------------------------------------------------- vault service end to end (fake server)

const EXT_ORIGIN = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
const RP_ID = 'abcdefghijklmnopabcdefghijklmnop';

// Fake authenticators: credential id -> secret; PRF = HMAC-SHA256(secret, salt).
function fakeKeys() {
  const authenticators = new Map();
  let present = null; // when set, only these credential ids answer (the key that is plugged in)
  const evaluatePrf = async (slots) => {
    const slot = slots.find((s) => authenticators.has(s.credential_id) && (!present || present.has(s.credential_id)));
    if (!slot) throw new DOMException('no key', 'NotAllowedError');
    const output = new Uint8Array(createHmac('sha256', authenticators.get(slot.credential_id)).update(fromBase64Url(slot.prf_salt)).digest());
    return { slot, output };
  };
  const enroll = (label = 'Key A') => {
    const credentialId = new Uint8Array(nodeRandom(32));
    authenticators.set(toBase64Url(credentialId), nodeRandom(32));
    return { credentialId, rpId: RP_ID, label };
  };
  const only = (...keys) => {
    present = keys.length ? new Set(keys.map((k) => toBase64Url(k.credentialId))) : null;
  };
  return { evaluatePrf, enroll, only, authenticators };
}

function setup({ ext = fakeExt() } = {}) {
  setExtForTests(ext);
  const server = new FakeHomefolder();
  server.addToken('tok-good-123', { folder: 'secrets/totp', operations: ['list', 'read', 'create'], origins: [EXT_ORIGIN] });
  const fetchImpl = server.fetchAs(EXT_ORIGIN);
  const client = new HomefolderClient({ tenantOrigin: server.tenantOrigin, token: 'tok-good-123', fetchImpl });
  const config = { provider: 'homefolder', tenantOrigin: server.tenantOrigin, folder: 'secrets/totp', token: 'tok-good-123' };
  const backend = homefolder.openBackend(config, { fetchImpl });
  const keys = fakeKeys();
  const vault = new VaultService({ backend, evaluatePrf: keys.evaluatePrf, deviceLabel: 'test' });
  const localVault = new VaultService({ backend: local.openBackend({ provider: 'local' }), evaluatePrf: keys.evaluatePrf, deviceLabel: 'test' });
  return { server, client, config, fetchImpl, backend, vault, localVault, ...keys };
}

const entry = (issuer, secret = 'JBSWY3DPEHPK3PXP') => newEntry({ issuer, account: 'a', secret, domains: [`${issuer.toLowerCase()}.com`] });
const SECRET2 = 'KRUGS4ZANFZSAYJAORSXG5BAONSWG4TF';

test('create, add entries, lock, unlock with key and recovery code', async () => {
  const { server, vault, enroll } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes });
  assert.ok(server.files.has('secrets/totp/vault.0000000001.bin'));
  assert.equal(server.files.get('secrets/totp/vault.0000000001.bin').final, true);

  await vault.mutate('add', ({ payload }) => payload.entries.push(newEntry({ issuer: 'GitHub', account: 'a', secret: 'JBSWY3DPEHPK3PXP', domains: ['github.com'] })));
  assert.equal((await vault.current()).payload.entries.length, 1);

  await store.lock();
  const loaded = await vault.loadForUnlock();
  assert.equal(loaded.envelope.version, 2);
  assert.equal((await vault.unlockWithSecurityKey(loaded, RP_ID)).entries.length, 1);

  await store.lock();
  await assert.rejects(vault.unlockWithRecoveryCode(loaded, fmt.newRecoveryCode().code), /does not match/);
  assert.equal((await vault.unlockWithRecoveryCode(loaded, recovery.code)).entries[0].issuer, 'GitHub');
  await assert.rejects(vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes }), /already exists/);
});

test('concurrent writers: the loser retries on top and nothing is lost', async () => {
  const { vault, enroll, backend, evaluatePrf } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const otherDevice = new VaultService({ backend, evaluatePrf, deviceLabel: 'other' });
  let raced = false;
  await vault.mutate('device A adds', async ({ payload }) => {
    if (!raced) {
      raced = true; // another device saves between our read and our write
      await otherDevice.mutate('device B adds', ({ payload: p }) => p.entries.push(newEntry({ issuer: 'B', account: 'b', secret: 'JBSWY3DPEHPK3PXP', domains: ['b.com'] })));
    }
    payload.entries.push(newEntry({ issuer: 'A', account: 'a', secret: 'JBSWY3DPEHPK3PXP', domains: ['a.com'] }));
  });
  const { envelope, payload } = await vault.current();
  assert.equal(envelope.version, 3);
  assert.deepEqual(payload.entries.map((e) => e.issuer).sort(), ['A', 'B']);
});

test('junk and rollback are detected', async () => {
  const { server, vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.mutate('v2', ({ payload }) => payload.entries.push(newEntry({ issuer: 'K', account: '', secret: 'JBSWY3DPEHPK3PXP', domains: ['k.com'] })));

  // Junk file with a higher version: skipped, and the next save goes above it.
  server.files.set('secrets/totp/vault.0000000009.bin', { bytes: utf8('{"not":"a vault"}'), final: true });
  const saved = await vault.mutate('v10', ({ payload }) => payload.entries.push(newEntry({ issuer: 'L', account: '', secret: 'JBSWY3DPEHPK3PXP', domains: ['l.com'] })));
  assert.equal(saved.envelope.version, 10);
  assert.equal(saved.payload.entries.length, 2);

  // Server hides versions >= 2: the browser has seen 10, so it refuses.
  for (const k of [...server.files.keys()]) if (!k.endsWith('0000000001.bin')) server.files.delete(k);
  await store.lock();
  await assert.rejects(vault.loadForUnlock(), RollbackError);
});

test('offline unlock uses the encrypted cache', async () => {
  const { server, vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await store.lock();
  server.offline = true;
  const loaded = await vault.loadForUnlock();
  assert.equal(loaded.source, 'cache');
  await vault.unlockWithSecurityKey(loaded, RP_ID);
});

test('second key and revocation', async () => {
  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const second = enroll();
  const { envelope } = await vault.addSecurityKeySlot({ ...second, label: 'Key B' });
  const keySlots = envelope.slots.filter((s) => s.type === 'fido2-prf');
  assert.equal(keySlots.length, 2);
  await vault.revokeSlot(keySlots[0].id);
  await assert.rejects(vault.revokeSlot(keySlots[1].id), /last security key/);
  const { envelope: env2 } = await vault.replaceRecoveryCode(fmt.newRecoveryCode().bytes);
  assert.equal(env2.slots.filter((s) => s.type === 'recovery-code').length, 1);
});

// ---------------------------------------------------------------- revocation

const SSH_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGRB0ZoV2r9QOJ1pbbSBCz2X0mVmJx1oLCCv2RdnzvUm';
const slotNamed = (envelope, label) => envelope.slots.find((s) => s.label === label);
const labels = (envelope) => envelope.slots.map((s) => s.label);

test('revoking a key locks it out for good, while a key in a safe, the recovery code and SSH backups keep working untouched', async () => {
  const { vault, enroll, only, evaluatePrf } = setup();
  const recovery = fmt.newRecoveryCode();
  const [daily, safe, lost] = [enroll('Daily'), enroll('Safe'), enroll('Lost')];
  await vault.createVault({ keys: [daily, safe, lost], recoveryCodeBytes: recovery.bytes });
  await vault.addSshKeySlot(SSH_KEY, 'Laptop');
  const before = (await vault.current()).envelope;
  const lostSlot = slotNamed(before, 'Lost');
  const lostSecret = (await evaluatePrf([lostSlot])).output;
  const oldDek = await fmt.unwrapDek({ vaultId: before.vault_id, slot: lostSlot, secret: lostSecret });

  vault.evaluatePrf = () => assert.fail('revoking must not ask for a touch');
  await vault.revokeSlot(lostSlot.id);
  await vault.mutate('later', ({ payload }) => payload.entries.push(entry('Later')));
  vault.evaluatePrf = evaluatePrf;

  // What the thief can do with the raw file, ignoring every check Touchcode makes.
  const { envelope } = await vault.current();
  assert.deepEqual(labels(envelope), ['Daily', 'Safe', 'Recovery code', 'Laptop']);
  await assert.rejects(fmt.openEnvelope(envelope, oldDek), /Authentication failed/);
  for (const slot of envelope.slots) {
    await assert.rejects(fmt.unwrapDek({ vaultId: envelope.vault_id, slot, secret: lostSecret }), /Authentication failed/);
    await assert.rejects(fmt.unwrapDek({ vaultId: envelope.vault_id, slot: { ...lostSlot, wrap: slot.wrap }, secret: lostSecret }), /Authentication failed/);
  }

  await store.lock();
  const loaded = await vault.loadForUnlock();
  only(lost);
  await assert.rejects(vault.openWithSecurityKey(loaded, RP_ID), { name: 'NotAllowedError' });
  for (const key of [daily, safe]) {
    only(key);
    assert.equal((await vault.openWithSecurityKey(loaded, RP_ID)).entries[0].issuer, 'Later');
  }
  assert.equal((await vault.openWithRecoveryCode(loaded, recovery.code)).entries[0].issuer, 'Later');

  // Again, now that every slot is sealed to its public key.
  only(daily);
  await vault.unlockWithSecurityKey(loaded, RP_ID);
  await vault.revokeSlot(slotNamed(loaded.envelope, 'Daily').id);
  await store.lock();
  only(safe);
  assert.equal((await vault.openWithSecurityKey(await vault.loadForUnlock(), RP_ID)).entries.length, 1);
});

test('replacing the recovery code locks the old one out and keeps the rest', async () => {
  const { vault, enroll } = setup();
  const [first, second] = [fmt.newRecoveryCode(), fmt.newRecoveryCode()];
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: first.bytes });
  const old = (await vault.current()).envelope;
  const oldDek = await fmt.unwrapDek({ vaultId: old.vault_id, slot: slotNamed(old, 'Recovery code'), secret: first.bytes });
  const { envelope } = await vault.replaceRecoveryCode(second.bytes);
  await assert.rejects(fmt.openEnvelope(envelope, oldDek), /Authentication failed/);
  await store.lock();
  const loaded = await vault.loadForUnlock();
  await assert.rejects(vault.openWithRecoveryCode(loaded, first.code), /does not match/);
  await vault.openWithRecoveryCode(loaded, second.code);
  await vault.openWithSecurityKey(loaded, RP_ID);
});

test('slot public keys stay inside the encrypted vault', async () => {
  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll('A'), enroll('B')], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const { envelope, payload } = await vault.revokeSlot(slotNamed((await vault.current()).envelope, 'B').id);
  const file = JSON.stringify(envelope);
  assert.equal(Object.keys(payload.slot_keys).length, 2, 'the revoked key is forgotten');
  assert.ok(Object.values(payload.slot_keys).every((k) => !file.includes(k)));
});

// Runs fn as another browser: its own storage.local and session, same cloud folder.
async function inBrowser(browser, fn) {
  const mine = ext();
  setExtForTests(browser);
  try {
    return await fn();
  } finally {
    setExtForTests(mine);
  }
}

test('a browser left unlocked during a revocation locks instead of saving over it with the old key', async () => {
  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll('A'), enroll('B')], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const other = fakeExt();
  await inBrowser(other, async () => vault.unlockWithSecurityKey(await vault.loadForUnlock(), RP_ID));
  await vault.revokeSlot(slotNamed((await vault.current()).envelope, 'B').id);

  await inBrowser(other, async () => {
    await assert.rejects(vault.mutate('add', ({ payload }) => payload.entries.push(entry('X'))), VaultRekeyedError);
    assert.equal(await store.getSession(), null);
    await vault.unlockWithSecurityKey(await vault.loadForUnlock(), RP_ID);
    await vault.mutate('add', ({ payload }) => payload.entries.push(entry('X')));
  });
  const { envelope, payload } = await vault.refresh();
  assert.deepEqual([envelope.version, labels(envelope), payload.entries.length], [3, ['A', 'Recovery code'], 1]);
});

test('versions written with a replaced vault key are ignored, by unlocked and locked browsers', async () => {
  const { vault, enroll, backend } = setup();
  await vault.createVault({ keys: [enroll('A'), enroll('B')], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const { envelope: old, session: { dekRaw: oldDek }, payload } = await vault.current();
  await vault.revokeSlot(slotNamed(old, 'B').id);
  const stale = await fmt.sealEnvelope({ header: { ...fmt.headerOf(old), version: 3 }, dekRaw: oldDek, payload: { ...payload, version: 3 } });
  await backend.createFinal(fmt.filenameForVersion(3), fmt.serializeEnvelope(stale));

  assert.equal((await vault.refresh()).envelope.version, 2);
  await store.lock();
  const loaded = await vault.loadForUnlock();
  assert.equal(loaded.envelope.version, 2);
  await vault.unlockWithSecurityKey(loaded, RP_ID);
  assert.equal((await vault.mutate('next', () => {})).envelope.version, 4);
});

test('importing files saved before or after a revocation', async () => {
  const { vault, localVault, enroll } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll('A'), enroll('B')], recoveryCodeBytes: recovery.bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('Old')));
  const before = parseVaultFile((await vault.exportFile()).bytes);
  await vault.mutate('swap', ({ payload }) => {
    payload.entries = [entry('New', SECRET2)];
  });
  await vault.revokeSlot(slotNamed(before, 'B').id);
  await assert.rejects(vault.importEnvelope(before), (err) => err instanceof ForeignVaultError && /before or after a key was revoked/.test(err.message));
  assert.equal((await vault.importEnvelope(before, { rpIds: RP_ID })).added, 1);
  const after = parseVaultFile((await vault.exportFile()).bytes);

  // Another storage that still has, and has unlocked, the older copy.
  await store.lock();
  await localVault.importEnvelope(before);
  await localVault.unlockWithRecoveryCode(await localVault.loadForUnlock(), recovery.code);
  assert.equal((await localVault.importEnvelope(after, { recoveryCode: recovery.code })).result, 'stored');
  assert.equal((await localVault.current()).payload.entries.length, 2, 'the session moved on to the new vault key');

  await store.lock();
  await fakeRemoveLocal('tc.local.files');
  await fakeRemoveLocal('tc.highestSeen');
  await assert.rejects(localVault.importEnvelope(before), /the file is from before/);
});

test('older versions can be deleted from browser storage, but not from Homefolder', async () => {
  const { vault, localVault, enroll } = setup();
  await localVault.createVault({ keys: [enroll('A'), enroll('B')], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await localVault.revokeSlot(slotNamed((await localVault.current()).envelope, 'B').id);
  assert.equal((await localVault.olderVersions()).length, 1);
  assert.equal(await localVault.deleteOlderVersions(), 1);
  assert.deepEqual((await localVault.listVersions()).map((v) => v.version), [2]);
  await localVault.refresh();
  await assert.rejects(vault.deleteOlderVersions(), /does not let Touchcode delete/);
});

test('an unknown token is refused with a readable 401', async () => {
  const { server } = setup();
  const anon = new HomefolderClient({ tenantOrigin: server.tenantOrigin, token: 'tok-wrong-123', fetchImpl: server.fetchAs(EXT_ORIGIN) });
  await assert.rejects(anon.inspectToken(), (err) => err.status === 401);
  assert.equal(server.log.at(-1).result, 'unauthorized');
});

// ---------------------------------------------------------------- providers

test('provider registry and legacy config', async () => {
  setExtForTests(fakeExt());
  assert.deepEqual(PROVIDERS.map((p) => p.id), ['local', 'homefolder']);
  assert.throws(() => getProvider('dropbox'), /unknown storage provider/);
  assert.deepEqual(await store.getConfig(), { provider: 'local' });
  // Saved before providers existed.
  await fakeSetLocal('tc.config', { tenantOrigin: 'https://me.homefolder.test', folder: 'secrets/totp', token: 'tok-good-123' });
  assert.equal((await store.getConfig()).provider, 'homefolder');
  assert.throws(() => homefolder.validateConfig({ provider: 'homefolder', tenantOrigin: 'http://evil.test', folder: 'x', token: 'tok-good-123' }), /https/);
});

async function fakeSetLocal(key, value) {
  await ext().storage.local.set({ [key]: value });
}

async function fakeRemoveLocal(key) {
  await ext().storage.local.remove(key);
}

test('connecting to Homefolder in Chrome and Firefox gives a token the extension can use', async () => {
  for (const [origin, redirectUri] of [
    [EXT_ORIGIN, `https://${RP_ID}.chromiumapp.org/`],
    ['moz-extension://5b0f8e0c-0d1c-4a52-9d2e-3f4a5b6c7d8e', `https://${'a1'.repeat(20)}.extensions.allizom.org/`],
  ]) {
    const server = new FakeHomefolder();
    const env = {
      origin,
      clientName: 'Touchcode (test)',
      redirectUri: () => redirectUri,
      fetchImpl: server.fetchAs(origin),
      launchWebAuthFlow: async (url) => {
        const { pathname, search } = new URL(url);
        const res = await server.handle('GET', pathname + search, {}, new Uint8Array());
        assert.equal(res.status, 302, res.body);
        return res.headers.location;
      },
    };
    const approve = homefolder.connectMethods.find((m) => m.id === 'approve');
    const config = await approve.run({ baseOrigin: 'https://homefolder.ai', folder: 'secrets/totp' }, env);
    assert.equal((await homefolder.check(config, env)).level, 'ok');
    await assert.rejects(homefolder.check(config, { ...env, fetchImpl: server.fetchAs('chrome-extension://pppppppppppppppppppppppppppppppp') }));
  }
});

test('homefolder check reports permissions', async () => {
  const { server, config, fetchImpl } = setup();
  assert.equal((await homefolder.check(config, { fetchImpl })).level, 'ok');
  server.addToken('tok-broad-123', { folder: 'secrets/totp', operations: ['list', 'read', 'create', 'modify'], origins: [EXT_ORIGIN] });
  assert.match((await homefolder.check({ ...config, token: 'tok-broad-123' }, { fetchImpl })).message, /more permissions than needed \(modify\)/);
  server.addToken('tok-narrow-123', { folder: 'secrets/totp', operations: ['list', 'read'], origins: [EXT_ORIGIN] });
  await assert.rejects(homefolder.check({ ...config, token: 'tok-narrow-123' }, { fetchImpl }), /missing permissions on secrets\/totp: create/);
});

test('local backend: immutable files, conflicts, pruning', async () => {
  setExtForTests(fakeExt());
  const backend = local.openBackend({ provider: 'local' });
  await backend.createFinal('vault.0000000001.bin', utf8('one'));
  await backend.createFinal('vault.0000000001.bin', utf8('one')); // identical retry is fine
  await assert.rejects(backend.createFinal('vault.0000000001.bin', utf8('two')), BackendConflictError);
  for (let v = 2; v <= LOCAL_KEEP_VERSIONS + 3; v++) await backend.createFinal(fmt.filenameForVersion(v), utf8(String(v)));
  const names = (await backend.list()).sort();
  assert.equal(names.length, LOCAL_KEEP_VERSIONS);
  assert.equal(names.at(-1), fmt.filenameForVersion(LOCAL_KEEP_VERSIONS + 3), 'newest version is kept');
  assert.deepEqual(await backend.read(names.at(-1)), utf8(String(LOCAL_KEEP_VERSIONS + 3)));
});

test('vault in browser storage: create, edit, lock, unlock', async () => {
  const { localVault: vault, enroll, server } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub')));
  await store.lock();
  const loaded = await vault.loadForUnlock();
  assert.equal(loaded.envelope.version, 2);
  assert.equal((await vault.unlockWithSecurityKey(loaded, RP_ID)).entries[0].issuer, 'GitHub');
  assert.equal(server.files.size, 0, 'nothing was sent to the cloud');
});

// ---------------------------------------------------------------- multiple keys

test('several keys at creation, each unlocks; names are shown and renamable', async () => {
  const { vault, enroll, only } = setup();
  const blue = enroll('Blue YubiKey');
  const spare = enroll('Spare key');
  const touched = [];
  await vault.createVault({ keys: [blue, spare], recoveryCodeBytes: fmt.newRecoveryCode().bytes, onTouch: (label) => touched.push(label) });
  assert.deepEqual(touched, ['Blue YubiKey', 'Spare key']);

  for (const key of [blue, spare]) {
    await store.lock();
    only(key);
    const loaded = await vault.loadForUnlock();
    assert.deepEqual(vault.usableKeySlots(loaded.envelope, RP_ID).map((s) => s.label), ['Blue YubiKey', 'Spare key']);
    await vault.unlockWithSecurityKey(loaded, RP_ID);
    const { envelope, session } = await vault.current();
    assert.equal(envelope.slots.find((s) => s.id === session.slotId).label, key.label, 'the session knows which key opened it');
  }
  only();

  const { envelope } = await vault.current();
  const blueSlot = envelope.slots.find((s) => s.label === 'Blue YubiKey');
  const renamed = await vault.renameSlot(blueSlot.id, 'Blue key (keychain)');
  assert.equal(renamed.envelope.slots.find((s) => s.id === blueSlot.id).label, 'Blue key (keychain)');
  await assert.rejects(vault.renameSlot(blueSlot.id, ''), /key name/);
  await assert.rejects(vault.renameSlot(blueSlot.id, 'x'.repeat(65)), /key name/);

  // The same physical key cannot be added twice.
  await assert.rejects(vault.addSecurityKeySlot({ ...blue, label: 'Again' }), /already enrolled/);
  const third = await vault.addSecurityKeySlot(enroll('Third'));
  assert.equal(third.envelope.slots.filter((s) => s.type === 'fido2-prf').length, 3);
});

// ---------------------------------------------------------------- export / import

test('export, then import into an empty storage and unlock with the recovery code', async () => {
  const { vault, localVault, enroll } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub')));
  const { filename, bytes } = await vault.exportFile();
  const { envelope } = await vault.current();
  assert.equal(filename, exportFilename(envelope));
  assert.match(filename, /^touchcode-vault-[A-Za-z0-9_-]{8}-v2\.json$/);
  assert.ok(!new TextDecoder().decode(bytes).includes('GitHub'), 'export is encrypted');

  await store.lock();
  const result = await localVault.importEnvelope(parseVaultFile(bytes));
  assert.deepEqual([result.result, result.version], ['stored', 2]);
  const loaded = await localVault.loadForUnlock();
  assert.equal((await localVault.unlockWithRecoveryCode(loaded, recovery.code)).entries[0].issuer, 'GitHub');
  assert.throws(() => parseVaultFile(utf8('{"not":"a vault"}')), /not a Touchcode vault/);
});

test('importing an older copy of the same vault merges missing codes', async () => {
  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub')));
  const old = parseVaultFile((await vault.exportFile()).bytes);
  await vault.mutate('delete', ({ payload }) => {
    payload.entries = [entry('Other', SECRET2)];
  });
  const merged = await vault.importEnvelope(old);
  assert.deepEqual([merged.result, merged.added], ['merged', 1]);
  assert.deepEqual((await vault.current()).payload.entries.map((e) => e.issuer).sort(), ['GitHub', 'Other']);
  assert.equal((await vault.importEnvelope(old)).result, 'unchanged');
});

test('importing a different vault needs its key or recovery code', async () => {
  const { vault, localVault, enroll, only } = setup();
  const otherRecovery = fmt.newRecoveryCode();
  const otherKey = enroll('Other vault key');
  await localVault.createVault({ keys: [otherKey], recoveryCodeBytes: otherRecovery.bytes });
  await localVault.mutate('add', ({ payload }) => payload.entries.push(entry('Foreign', SECRET2), entry('Dup')));
  const foreign = parseVaultFile((await localVault.exportFile()).bytes);

  const mainKey = enroll('Main key');
  await vault.createVault({ keys: [mainKey], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('Dup')));
  only(mainKey); // the other vault's key is not plugged in
  await assert.rejects(vault.importEnvelope(foreign), ForeignVaultError);
  await assert.rejects(vault.importEnvelope(foreign, { recoveryCode: fmt.newRecoveryCode().code }), /does not match/);
  const merged = await vault.importEnvelope(foreign, { recoveryCode: otherRecovery.code });
  assert.equal(merged.added, 1, 'a code with the same secret is not duplicated');
  only();
  // With the other vault's key enrolled in this browser, a touch is enough.
  await vault.mutate('drop', ({ payload }) => {
    payload.entries = payload.entries.filter((e) => e.issuer !== 'Foreign');
  });
  assert.equal((await vault.importEnvelope(foreign, { rpIds: [RP_ID] })).added, 1);
});

test('switching storage: copy a newer version of the same vault while locked', async () => {
  const { vault, localVault, enroll } = setup();
  await localVault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const v1 = parseVaultFile((await localVault.exportFile()).bytes);
  await store.lock();
  // Local -> cloud: the cloud is empty, so the vault is copied as is.
  assert.equal((await vault.importEnvelope(v1)).result, 'stored');
  await vault.unlockWithSecurityKey(await vault.loadForUnlock(), RP_ID);
  await vault.mutate('add in cloud', ({ payload }) => payload.entries.push(entry('Cloud')));
  const v2 = parseVaultFile((await vault.exportFile()).bytes);
  await store.lock();
  // Cloud -> local: local holds version 1 of the same vault, so version 2 is added.
  assert.deepEqual([(await localVault.importEnvelope(v2)).result, (await localVault.listVersions()).length], ['stored', 2]);
  // Copying the same or an older version again explains why nothing changed.
  await assert.rejects(localVault.importEnvelope(v1), /already holds this vault at version 2/);
  await localVault.unlockWithSecurityKey(await localVault.loadForUnlock(), RP_ID);
  assert.equal((await localVault.current()).payload.entries[0].issuer, 'Cloud');
});

test('import never rolls a storage back', async () => {
  const { localVault, enroll } = setup();
  await localVault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const v1 = parseVaultFile((await localVault.exportFile()).bytes);
  await localVault.mutate('v2', ({ payload }) => payload.entries.push(entry('X')));
  await store.lock();
  // Local files wiped (e.g. by hand) while the rollback record survives.
  await fakeRemoveLocal('tc.local.files');
  await assert.rejects(localVault.importEnvelope(v1), /look like a rollback/);
});

// ---------------------------------------------------------------- SSH key backup

function hasAge() {
  try {
    execFileSync('which', ['age'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

test('SSH key backup: age decrypts a code that unlocks the vault; revocable', { skip: !hasAge() && 'age CLI not installed' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tc-sshslot-'));
  try {
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'alice@laptop', '-f', join(dir, 'id')]);
    const pub = readFileSync(join(dir, 'id.pub'), 'utf8');
    const { vault, enroll } = setup();
    await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
    await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub')));
    const { slot, envelope } = await vault.addSshKeySlot(pub);
    assert.equal(slot.label, 'alice@laptop', 'named after the key comment by default');
    assert.equal(slot.ssh_key, pub.split(' ').slice(0, 2).join(' '));
    assert.ok(!envelope.slots.some((s) => s.ssh_key?.includes('alice')), 'the key comment is not stored with the key');
    await assert.rejects(vault.addSshKeySlot(pub, 'again'), /already backs up/);

    // Offline recovery from an exported file, with nothing but jq-like extraction and age.
    const exported = JSON.parse(new TextDecoder().decode((await vault.exportFile()).bytes));
    writeFileSync(join(dir, 'backup.age'), exported.slots.find((s) => s.type === 'ssh-age').age);
    const code = execFileSync('age', ['-d', '-i', join(dir, 'id'), join(dir, 'backup.age')], { encoding: 'utf8' });
    assert.match(code, /^([A-Z2-7]{4}-){12}[A-Z2-7]{4}\n$/);

    await store.lock();
    const loaded = await vault.loadForUnlock();
    assert.equal((await vault.unlockWithRecoveryCode(loaded, code)).entries[0].issuer, 'GitHub');
    const { session } = await vault.current();
    assert.equal(session.slotId, slot.id, 'the session knows the SSH backup opened it');

    await vault.revokeSlot(slot.id);
    await store.lock();
    await assert.rejects(vault.unlockWithRecoveryCode(await vault.loadForUnlock(), code), /does not match/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('SSH key backup refuses unsupported keys and checks slots', async () => {
  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await assert.rejects(vault.addSshKeySlot('ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY= me'), /cannot encrypt to ecdsa/);
  await assert.rejects(vault.addSshKeySlot('not a key'), /OpenSSH public key/);
  const { slot } = await vault.addSshKeySlot('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGRB0ZoV2r9QOJ1pbbSBCz2X0mVmJx1oLCCv2RdnzvUm', 'Laptop key');
  assert.equal(slot.label, 'Laptop key');
  assert.throws(() => fmt.validateSlot({ ...slot, ssh_key: `${slot.ssh_key} comment` }), /without a comment/);
  assert.throws(() => fmt.validateSlot({ ...slot, age: 'plain text' }), /slot.age/);
});

// ---------------------------------------------------------------- bulk import

// Shape of a LastPass Authenticator export, as in Bitwarden Authenticator's importer tests.
function lastPassExport(accounts) {
  const base = { issuerName: '', originalIssuerName: '', userName: '', originalUserName: '', pushNotification: false, timeStep: 30, digits: 6, creationTimestamp: 1234567890, isFavorite: false, algorithm: 'SHA1', folderData: null, backupInfo: null };
  return utf8(JSON.stringify({
    deviceId: 'device-123', deviceSecret: 'secret-456', localDeviceId: 'local-789', deviceName: 'My Device', version: 1,
    accounts: accounts.map((a, i) => ({ ...base, accountID: `account-${i}`, ...a })),
    folders: [],
  }));
}

test('LastPass Authenticator export parsing', () => {
  const { importer, items, skipped } = parseAuthenticatorExport(lastPassExport([
    { issuerName: 'GitHub', originalIssuerName: 'GitHub', userName: 'alice', originalUserName: 'alice', secret: 'JBSWY3DPEHPK3PXP' },
    // Renamed in the app: the edited names win.
    { issuerName: 'Work mail', originalIssuerName: 'Google', userName: '', originalUserName: 'a@corp.example', secret: 'kruh s4za nfzs ayja orsx g5ba onsw g4tf', algorithm: 'sha256', digits: 8, timeStep: 60 },
    { issuerName: 'LastPass', pushNotification: true, secret: '' },
    { issuerName: 'Legacy', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'MD5' },
  ]));
  assert.equal(importer.id, 'lastpass');
  assert.deepEqual(items.map((i) => [i.issuer, i.account, i.secret, i.algorithm, i.digits, i.period]), [
    ['GitHub', 'alice', 'JBSWY3DPEHPK3PXP', 'SHA1', 6, 30],
    ['Work mail', 'a@corp.example', 'KRUHS4ZANFZSAYJAORSXG5BAONSWG4TF', 'SHA256', 8, 60],
  ]);
  assert.deepEqual(skipped.map((s) => s.name), ['LastPass', 'Legacy']);
  assert.match(skipped[0].reason, /push-notification/);
  assert.match(skipped[1].reason, /MD5/);
  assert.throws(() => parseAuthenticatorExport(utf8('not json')), /not JSON/);
  assert.throws(() => parseAuthenticatorExport(utf8('{"entries":[]}')), /not a supported export.*LastPass Authenticator/);
});

test('bulk add saves one version and skips codes already in the vault', async () => {
  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub')));
  const { items } = parseAuthenticatorExport(lastPassExport([
    { issuerName: 'GitHub', secret: 'JBSWY3DPEHPK3PXP' },
    { issuerName: 'Other', secret: SECRET2 },
  ]));
  const result = await vault.addEntries(items.map((i) => newEntry({ ...i, domains: i.issuer === 'Other' ? ['other.example'] : [] })));
  assert.deepEqual(result, { added: 1, duplicates: 1 });
  const { envelope, payload } = await vault.current();
  assert.equal(envelope.version, 3);
  assert.deepEqual(payload.entries.map((e) => [e.issuer, e.domains]), [['GitHub', ['github.com']], ['Other', ['other.example']]]);
  assert.deepEqual(await vault.addEntries([newEntry({ issuer: 'Again', secret: SECRET2 })]), { added: 0, duplicates: 1 });
  assert.equal((await vault.current()).envelope.version, 3, 'nothing new, nothing saved');
});

// ---------------------------------------------------------------- Firefox relying party

test('both browsers prefer a shared reserved domain as the WebAuthn relying party', async () => {
  const { localRpIds, ownRpId, requestKeyAccess, SHARED_RP_ID, SHARED_RP_ORIGIN_PATTERN } = await import('../src/lib/webauthn.js');
  const saved = globalThis.location;
  const requests = [];
  try {
    assert.match(SHARED_RP_ID, /^[a-z0-9-]+\.invalid$/);
    globalThis.location = { protocol: 'moz-extension:', hostname: FF_HOST, origin: `moz-extension://${FF_HOST}` };
    assert.deepEqual(localRpIds(), ['touchcode.invalid', FF_HOST]);
    assert.equal(ownRpId(), FF_HOST);
    globalThis.location = { protocol: 'chrome-extension:', hostname: RP_ID, origin: EXT_ORIGIN };
    assert.deepEqual(localRpIds(), ['touchcode.invalid', RP_ID], 'Chrome falls back to the extension ID');

    const checks = [];
    setExtForTests({ permissions: { request: async (p) => (requests.push(p), requests.length === 1), contains: async (p) => (checks.push(p), false) } });
    assert.equal(await requestKeyAccess(), false, 'Chrome only checks: a person who withheld site access is not asked on every touch');
    assert.deepEqual([requests.length, checks], [0, [{ origins: [SHARED_RP_ORIGIN_PATTERN] }]]);
    globalThis.location = { protocol: 'moz-extension:', hostname: FF_HOST, origin: `moz-extension://${FF_HOST}` };
    assert.equal(await requestKeyAccess(), true, 'Firefox asks');
    assert.deepEqual(requests[0], { origins: [SHARED_RP_ORIGIN_PATTERN] });
    assert.equal(await requestKeyAccess(), false, 'refused access is not an error: keys fall back to this browser only');
  } finally {
    globalThis.location = saved;
  }
});

const FF_HOST = '3f0c1a52-7d4e-4b8a-9c1e-6a2b5d8f0e17';

// A browser that refuses some relying party IDs up front, as Firefox before 150 does.
async function withFakeWebauthn(refused, fn) {
  const saved = { location: globalThis.location, pkc: globalThis.PublicKeyCredential, credentials: Object.getOwnPropertyDescriptor(navigator, 'credentials') };
  const calls = [];
  const authData = async (rpId) => {
    const data = new Uint8Array(37);
    data.set(new Uint8Array(createHash('sha256').update(rpId).digest()));
    data[32] = 0x05; // user present and verified
    return data;
  };
  const insecure = () => Object.assign(new Error('The operation is insecure.'), { name: 'SecurityError' });
  globalThis.location = { protocol: 'moz-extension:', hostname: FF_HOST, origin: `moz-extension://${FF_HOST}` };
  globalThis.PublicKeyCredential = function PublicKeyCredential() {};
  Object.defineProperty(navigator, 'credentials', {
    configurable: true,
    value: {
      create: async ({ publicKey }) => {
        calls.push(['create', publicKey.rp.id]);
        if (refused.includes(publicKey.rp.id)) throw insecure();
        const data = await authData(publicKey.rp.id);
        return { rawId: new Uint8Array([1, 2, 3]).buffer, getClientExtensionResults: () => ({ prf: { enabled: true } }), response: { getAuthenticatorData: () => data.buffer } };
      },
      get: async ({ publicKey }) => {
        calls.push(['get', publicKey.rpId]);
        if (refused.includes(publicKey.rpId)) throw insecure();
        const id = publicKey.allowCredentials[0].id;
        return { rawId: id.buffer.slice(id.byteOffset, id.byteOffset + id.byteLength), getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(32).fill(7).buffer } } }), response: { authenticatorData: (await authData(publicKey.rpId)).buffer } };
      },
    },
  });
  try {
    return await fn(calls);
  } finally {
    globalThis.location = saved.location;
    globalThis.PublicKeyCredential = saved.pkc;
    if (saved.credentials) Object.defineProperty(navigator, 'credentials', saved.credentials);
    else delete navigator.credentials;
  }
}

test('older Firefox: enrolling falls back to the install host, and unlocking finds slots of either kind', async () => {
  const { enrollSecurityKey, evaluatePrf } = await import('../src/lib/webauthn.js');
  await withFakeWebauthn(['touchcode.invalid'], async (calls) => {
    const key = await enrollSecurityKey({ label: 'Old Firefox key' });
    assert.equal(key.rpId, FF_HOST);
    assert.deepEqual(calls, [['create', 'touchcode.invalid'], ['create', FF_HOST]]);
    const slot = (rpId, id) => ({ id, rp_id: rpId, credential_id: toBase64Url(new Uint8Array([id.length])), prf_salt: toBase64Url(new Uint8Array(32)) });
    calls.length = 0;
    // A slot made by a newer Firefox comes first, is refused, then the install's own slot answers.
    const { slot: used } = await evaluatePrf([slot(FF_HOST, 'own'), slot('touchcode.invalid', 'synced')]);
    assert.equal(used.id, 'own');
    assert.deepEqual(calls, [['get', 'touchcode.invalid'], ['get', FF_HOST]]);
  });
  await withFakeWebauthn([], async (calls) => {
    assert.equal((await enrollSecurityKey({ label: 'New Firefox key' })).rpId, 'touchcode.invalid');
    assert.deepEqual(calls, [['create', 'touchcode.invalid']]);
  });
  await withFakeWebauthn(['touchcode.invalid'], async (calls) => {
    await assert.rejects(enrollSecurityKey({ label: 'x', rpIds: ['touchcode.invalid'] }), { name: 'SecurityError' }, 'registering for other browsers does not fall back');
    assert.deepEqual(calls, [['create', 'touchcode.invalid']]);
  });
  await withFakeWebauthn(['touchcode.invalid', FF_HOST], async () => {
    await assert.rejects(enrollSecurityKey({ label: 'x' }), { name: 'SecurityError' }, 'the last refusal is reported');
  });
});

// ---------------------------------------------------------------- vault size

test('a large vault saves and reads back; an unreadable newer version is reported, not rolled back over', async () => {
  const { localVault: vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  // Bulk imports made vaults past the old 8192-character payload limit unreadable.
  const many = Array.from({ length: 300 }, (_, i) => newEntry({ issuer: `Issuer ${i}`, account: `user${i}@example.com`, secret: base32Encode(new Uint8Array(nodeRandom(20))), domains: [`issuer${i}.com`] }));
  assert.deepEqual(await vault.addEntries(many), { added: 300, duplicates: 0 });
  await store.lock();
  const loaded = await vault.loadForUnlock();
  assert.equal((await vault.unlockWithSecurityKey(loaded, RP_ID)).entries.length, 300);

  // The newest version becomes unparseable (as the oversized ones were): say
  // so, instead of claiming newer versions were hidden.
  await vault.mutate('v3', ({ payload }) => payload.entries.push(entry('Newest', SECRET2)));
  const files = (await ext().storage.local.get('tc.local.files'))['tc.local.files'];
  files[fmt.filenameForVersion(3)] = Buffer.from('{"format":"touchcode-vault","format_version":99}').toString('base64');
  await ext().storage.local.set({ 'tc.local.files': files });
  await assert.rejects(vault.refresh(), (err) => {
    assert.ok(err instanceof UnreadableVersionError && err instanceof RollbackError);
    assert.match(err.message, /version 3 is in the storage, but this browser cannot read it \(unsupported vault format version\)/);
    assert.match(err.message, /Refusing to fall back to version 2/);
    return true;
  });
});

test('import domain guesses: name + .com, existing domains kept, no guess when unsure', () => {
  assert.equal(suggestDomain('GitHub'), 'github.com');
  assert.equal(suggestDomain('Bank of America'), 'bankofamerica.com');
  assert.equal(suggestDomain('AT&T'), 'att.com');
  assert.equal(suggestDomain('accounts.google.com'), 'accounts.google.com');
  for (const name of ['', '  ', '-bad-', 'Ünïcode', undefined]) assert.equal(suggestDomain(name), '', `no guess for ${JSON.stringify(name)}`);
});

// ---------------------------------------------------------------- auto-lock

test('saving postpones the auto-lock; an expired session is never revived', async () => {
  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const session = () => ext().storage.session.get('tc.session').then((o) => o['tc.session']);
  const setUntil = async (unlockedUntil) => ext().storage.session.set({ 'tc.session': { ...(await session()), unlockedUntil } });
  const autoLock = (await store.getSettings()).autoLockMinutes * 60_000;

  await setUntil(Date.now() + 5_000); // about to lock
  await vault.mutate('edit domains', ({ payload }) => payload.entries.push(entry('GitHub')));
  assert.ok((await session()).unlockedUntil > Date.now() + autoLock - 5_000, 'a save restarts the countdown');

  await setUntil(Date.now() + 5_000);
  assert.equal(await store.touchSession(), true);
  assert.ok((await session()).unlockedUntil > Date.now() + autoLock - 5_000);

  await setUntil(Date.now() - 1);
  assert.equal(await store.touchSession(), false);
  assert.equal(await store.getSession(), null, 'expired stays locked');
  await assert.rejects(vault.mutate('late', () => {}), /locked/);
});

test('codes take a touch every time: opening for codes never unlocks the settings session', async () => {
  const { vault, enroll } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub')));
  await store.lock();
  const loaded = await vault.loadForUnlock();
  assert.equal((await vault.openWithSecurityKey(loaded, RP_ID)).entries[0].issuer, 'GitHub');
  assert.equal(await store.getSession(), null);
  assert.equal((await vault.openWithRecoveryCode(loaded, recovery.code)).entries[0].issuer, 'GitHub');
  assert.equal(await store.getSession(), null);
  await assert.rejects(vault.current(), /locked/);
  assert.equal((await store.getCache()).version, 2, 'the encrypted cache is still refreshed for offline use');
  assert.equal(store.DEFAULT_SETTINGS.autoLockMinutes, 15);
});

test('autofill is on unless turned off for the domain, and the setting stays inside the encrypted vault', async () => {
  const both = entry('GitHub');
  assert.equal(both.autofill_off, undefined, 'entries without the setting, such as older ones, autofill');
  assert.equal(autofillDomain(both, 'login.github.com'), null);
  assert.equal(autofillDomain(both, 'evilgithub.com'), null);
  assert.equal(autofillDomain(newEntry({ issuer: 'X', secret: SECRET2, domains: ['https://X.example/'], autofill: false }), 'x.example'), null);
  const mixed = { ...both, domains: ['github.com', 'admin.github.com', 'github.dev'], autofill_off: ['admin.github.com', 'github.dev'] };
  assert.deepEqual(['github.com', 'gist.github.com', 'admin.github.com', 'a.admin.github.com', 'github.dev'].map((h) => autofillDomain(mixed, h)), ['github.com', null, null, null, null], 'only explicitly enabled hosts autofill');

  const { vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(mixed));
  const { envelope, payload } = await vault.current();
  assert.deepEqual(payload.entries[0].autofill_off, mixed.autofill_off);
  assert.doesNotMatch(JSON.stringify(envelope), /autofill|github/i);
  await assert.rejects(vault.mutate('bad', ({ payload: p }) => (p.entries[0].autofill_off = 'github.com')), /autofill_off/);
});

test('each hostname is explicit and imported bindings must be canonical', () => {
  const item = newEntry({ issuer: 'Example', secret: SECRET2, domains: ['example.com', 'https://Login.Example.com/', 'login.example.com'] });
  assert.deepEqual(item.domains, ['example.com', 'login.example.com']);
  assert.equal(autofillDomain(item, 'login.example.com'), 'login.example.com');
  assert.equal(autofillDomain(item, 'deeper.login.example.com'), null);
  const parentOnly = { ...item, domains: ['example.com'] };
  assert.deepEqual(selectForSite('login.example.com')([parentOnly, item]), [item]);
  for (const domain of ['*.example.com', 'https://example.com', 'Example.com', 'localhost', null]) {
    assert.throws(() => validateEntry({ ...item, domains: [domain] }));
  }
  assert.throws(() => validateEntry({ ...item, autofill_off: ['other.example.com'] }), /autofill_off/);
});

test('subdomain suggestions require a label boundary, skip exact matches and prefer the closest parent', () => {
  const item = { ...entry('Example'), domains: ['example.com', 'login.example.com'], autofill_off: ['login.example.com'] };
  for (const hostname of ['example.com', 'login.example.com', 'fakeexample.com', 'example.com.evil.test', 'bad..example.com']) {
    assert.deepEqual(subdomainChoices([item], hostname), []);
  }
  const [choice] = subdomainChoices([item], 'WWW.Login.Example.Com.');
  assert.equal(choice.hostname, 'www.login.example.com');
  assert.equal(choice.parent, 'login.example.com');
  assert.equal(choice.autofill, false);
  assert.equal('secret' in choice, false);
  assert.deepEqual(subdomainChoices([{ ...item, deleted: true }], 'www.example.com'), []);
  assert.deepEqual(subdomainChoices([item, { ...entry('Other'), domains: ['www.example.com'] }], 'www.example.com'), []);
});

test('one-time approval saves just the selected account and host without unlocking settings', async () => {
  const { vault, enroll } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes });
  const first = entry('Example');
  const second = { ...entry('Example', SECRET2), account: 'b' };
  await vault.addEntries([first, second]);
  await store.lock();
  const file = await vault.loadForUnlock();
  const hostname = 'www.example.com';
  const decline = await vault.openWithRecoveryCode(file, recovery.code, { hostname, confirmSubdomain: () => null });
  assert.equal(decline.entries.length, 2);
  assert.equal((await store.getCache()).version, file.envelope.version);
  const selected = await vault.openWithSecurityKey(file, RP_ID, {
    hostname,
    confirmSubdomain: (choices) => {
      assert.deepEqual(choices.map((c) => c.id), [first.id, second.id]);
      return second.id;
    },
  });
  assert.equal(await store.getSession(), null);
  assert.equal(selected.withheld, 1);
  assert.deepEqual(selected.entries.map((e) => e.id), [second.id]);
  assert.equal(autofillDomain(selected.entries[0], hostname), hostname);
  assert.equal(autofillDomain(selected.entries[0], 'login.example.com'), null);
  const latest = await vault.loadForUnlock();
  assert.equal(latest.envelope.version, file.envelope.version + 1);
  const all = await vault.openWithRecoveryCode(latest, recovery.code);
  assert.deepEqual(all.entries.map((e) => e.domains), [['example.com'], ['example.com', hostname]]);
  assert.equal(all.withheld, undefined);
  const again = await vault.openWithSecurityKey(latest, RP_ID, { hostname, confirmSubdomain: () => assert.fail('exact host') });
  assert.equal(again.entries.length, 1);
});

test('a pending subdomain approval cannot override a changed vault, survive lock or write offline', async () => {
  const { vault, enroll, server } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes });
  const item = entry('Example');
  await vault.addEntries([item]);
  const hostname = 'www.example.com';
  const approve = async (confirmSubdomain) => vault.openWithRecoveryCode(await vault.loadForUnlock(), recovery.code, { hostname, confirmSubdomain });
  await assert.rejects(approve(async () => {
    await vault.mutate('remove parent', ({ payload }) => { payload.entries[0].domains = ['new.example']; });
    return item.id;
  }), /vault changed/);
  assert.deepEqual((await vault.current()).payload.entries[0].domains, ['new.example']);
  await vault.mutate('restore parent', ({ payload }) => { payload.entries[0].domains = ['example.com']; });
  const version = (await store.getCache()).version;
  await assert.rejects(approve(async () => {
    await store.lock();
    return item.id;
  }), /lock or storage changed/);
  server.offline = true;
  await approve(() => assert.fail('offline'));
  assert.equal((await store.getCache()).version, version);
});

test('opening on a site keeps only its codes; the rest are dropped and counted', async () => {
  const { vault, enroll } = setup();
  const recovery = fmt.newRecoveryCode();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: recovery.bytes });
  const secrets = ['KRUGS4ZANFZSAYJAORSXG5BAONSWG4TF', 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U'];
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub'), entry('Bank', secrets[0]), entry('Mail', secrets[1])));
  await vault.mutate('delete', ({ payload }) => {
    payload.entries.find((e) => e.issuer === 'Mail').deleted = true;
  });
  await store.lock();
  const loaded = await vault.loadForUnlock();
  const onSite = await vault.openWithSecurityKey(loaded, RP_ID, { select: selectForSite('github.com') });
  assert.deepEqual(onSite.entries.map((e) => e.issuer), ['GitHub']);
  assert.equal(onSite.withheld, 1, 'the deleted entry is not counted');
  assert.ok(secrets.every((x) => !JSON.stringify(onSite).includes(x)), 'nothing returned refers to the other secrets');
  const viaCode = await vault.openWithRecoveryCode(loaded, recovery.code, { select: selectForSite('github.com') });
  assert.deepEqual([viaCode.entries.length, viaCode.withheld], [1, 1]);
  const unknown = await vault.openWithSecurityKey(loaded, RP_ID, { select: selectForSite('login.github.com') });
  assert.deepEqual([unknown.entries.length, unknown.withheld], [3, 0], 'a site without codes keeps them all, for one touch');
  assert.equal((await vault.openWithSecurityKey(loaded, RP_ID)).withheld, undefined);
});

test('key models are kept inside the encrypted vault', async () => {
  const { vault, enroll } = setup();
  const [a, b] = ['77010bd7-212a-4fc9-b236-d2ca5e9d4084', '6002f033-3c07-ce3e-d0f7-0ffe5ed42543'];
  await vault.createVault({ keys: [{ ...enroll('First'), aaguid: a }, { ...enroll('Unknown'), aaguid: null }], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.addSecurityKeySlot({ ...enroll('Second'), aaguid: b });
  const { envelope, payload } = await vault.current();
  assert.deepEqual(envelope.slots.filter((s) => s.type === 'fido2-prf').map((s) => [s.label, payload.key_models[s.id]]), [['First', a], ['Unknown', undefined], ['Second', b]]);
  assert.ok(!JSON.stringify(envelope).includes(a) && !JSON.stringify(envelope).includes('key_models'));
});

test('adding a key: no touch if registering gave the PRF output, and a failed touch or save can be retried', async () => {
  const { vault, enroll, evaluatePrf, only } = setup();
  const first = enroll('First');
  await vault.createVault({ keys: [first], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  let touches = 0;
  vault.evaluatePrf = (slots) => {
    touches += 1;
    return evaluatePrf(slots);
  };

  const spare = enroll('Spare');
  only(first); // the other connected key answers
  await assert.rejects(vault.addSecurityKeySlot(spare), { name: 'NotAllowedError' });
  only();
  const { mutate } = vault;
  vault.mutate = async () => {
    throw new Error('offline');
  };
  await assert.rejects(vault.addSecurityKeySlot(spare), /offline/);
  vault.mutate = mutate;
  await vault.addSecurityKeySlot(spare);
  assert.equal(touches, 2, 'the touch before the failed save is not asked for again');
  assert.equal(spare.prfOutput, null, 'the secret is dropped once saved');

  const oneTouch = enroll('One touch');
  oneTouch.prfSalt = new Uint8Array(nodeRandom(32));
  oneTouch.prfOutput = (await evaluatePrf([{ credential_id: toBase64Url(oneTouch.credentialId), prf_salt: toBase64Url(oneTouch.prfSalt) }])).output;
  await vault.addSecurityKeySlot(oneTouch);
  assert.equal(touches, 2);

  await store.lock();
  const loaded = await vault.loadForUnlock();
  for (const key of [spare, oneTouch]) {
    only(key);
    await vault.openWithSecurityKey(loaded, RP_ID);
  }
});

test('a browser-only key registered again for every browser: other browsers unlock with the shared slot', async () => {
  const { vault, enroll } = setup();
  const own = enroll('Blue key'); // rpId RP_ID: this Chrome's own ID
  await vault.createVault({ keys: [own], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.mutate('add', ({ payload }) => payload.entries.push(entry('GitHub')));
  const otherBrowser = ['touchcode.invalid', 'firefox-install-uuid'];
  assert.equal(vault.usableKeySlots((await vault.current()).envelope, otherBrowser).length, 0, 'another browser cannot use it yet');

  await vault.addSecurityKeySlot({ ...enroll('Blue key'), rpId: 'touchcode.invalid' });
  const { envelope } = await vault.current();
  assert.deepEqual(envelope.slots.filter((s) => s.type === 'fido2-prf').map((s) => [s.label, s.rp_id]), [['Blue key', RP_ID], ['Blue key', 'touchcode.invalid']]);
  await store.lock();
  const loaded = await vault.loadForUnlock();
  assert.deepEqual(vault.usableKeySlots(loaded.envelope, otherBrowser).map((s) => s.rp_id), ['touchcode.invalid']);
  assert.equal((await vault.openWithSecurityKey(loaded, otherBrowser)).entries[0].issuer, 'GitHub');
  assert.equal(vault.usableKeySlots(loaded.envelope, ['touchcode.invalid', RP_ID]).length, 2, 'both slots still work here');
});

test('a concurrent touch cannot undo lock or retarget an old save to a new session', async () => {
  const { vault, localVault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const first = await store.getSession();
  await assert.rejects(localVault.current(), /locked/);
  await Promise.all([store.touchSession(first.id), store.lock()]);
  assert.equal(await store.getSession(), null);
  await vault.unlockWithSecurityKey(await vault.loadForUnlock(), RP_ID);
  assert.equal(await store.touchSession(first.id), false);
  await assert.rejects(vault.mutate('late', async () => {
    await store.lock();
    await vault.unlockWithSecurityKey(await vault.loadForUnlock(), RP_ID);
  }), /session changed/);
  assert.equal((await vault.current()).envelope.version, 1);
  await assert.rejects(vault.mutate('expired', async () => {
    ext().storage.session.data.get('tc.session').unlockedUntil = Date.now() - 1;
  }), /locked/);
  assert.equal(await store.getSession(), null);
});

test('a pending unlock cannot restart a locked session', async () => {
  const { vault, enroll, evaluatePrf } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const loaded = await vault.loadForUnlock();
  vault.evaluatePrf = async (slots) => {
    await store.lock();
    return evaluatePrf(slots);
  };
  await assert.rejects(vault.unlockWithSecurityKey(loaded, RP_ID), /lock or storage changed/);
  await assert.rejects(vault.openWithSecurityKey(loaded, RP_ID), /lock or storage changed/);
  assert.equal(await store.getSession(), null);
});

test('a durable write finished after switching cannot replace the new provider cache', async () => {
  const { vault, backend, localVault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const { vaultId } = await store.getSession();
  const create = backend.createFinal.bind(backend);
  backend.createFinal = async (...args) => {
    await create(...args);
    await store.switchConfig({ provider: 'local' });
    await localVault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  };
  await assert.rejects(vault.mutate('slow write', () => {}), /Version 2 was saved/);
  assert.equal(await store.getHighestSeen(backend.id, vaultId), 2);
  assert.equal((await store.getCache()).backendId, 'local');
  assert.equal((await localVault.current()).envelope.version, 1);
});

test('delayed reads cannot roll back the offline cache across edits and key rotation', async () => {
  const { vault, enroll, server } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const first = await vault.loadForUnlock();
  const obsolete = await store.getCache();
  await vault.addEntries([entry('B')]);
  await assert.rejects(vault.openWithSecurityKey(first, RP_ID), store.StaleSnapshotError);
  const second = await vault.loadForUnlock();
  await vault.replaceRecoveryCode(fmt.newRecoveryCode().bytes);
  await assert.rejects(vault.unlockWithSecurityKey(second, RP_ID), store.StaleSnapshotError);
  assert.equal((await vault.current()).envelope.version, 3);
  server.offline = true;
  assert.equal((await vault.loadForUnlock()).envelope.version, 3);
  await ext().storage.local.set({ 'tc.cache': obsolete });
  await assert.rejects(vault.current(), store.StaleSnapshotError);
  await assert.rejects(vault.loadForUnlock(), store.StaleSnapshotError);
});

test('import rechecks the destination before storing a nonconsecutive version', async () => {
  const { localVault, vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const first = (await vault.current()).envelope;
  const { envelope } = await vault.mutate('second', () => {});
  await store.lock();
  const target = localVault.backend;
  const list = target.list.bind(target);
  let calls = 0;
  target.list = async () => {
    if (++calls === 2) await target.createFinal(fmt.filenameForVersion(1), fmt.serializeEnvelope(first));
    return list();
  };
  await assert.rejects(localVault.importEnvelope(envelope), /destination changed/);
  assert.deepEqual(await list(), [fmt.filenameForVersion(1)]);
});

test('independent histories merge missing codes and keep local credential and domain edits', async () => {
  const { localVault, vault, enroll } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.addEntries([entry('Shared')]);
  const base = (await vault.current()).envelope;
  await store.lock();
  await localVault.importEnvelope(base);
  await localVault.unlockWithSecurityKey(await localVault.loadForUnlock(), RP_ID);
  await localVault.mutate('local', ({ payload, header }) => {
    payload.entries[0].domains = ['local.example'];
    header.slots[0].label = 'Local key';
    payload.entries.push(entry('Local', SECRET2));
  });
  await store.lock();
  await vault.unlockWithSecurityKey(await vault.loadForUnlock(), RP_ID);
  await vault.addEntries([entry('Remote', 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U')]);
  const { envelope } = await vault.mutate('remote', () => {});
  await store.lock();
  await assert.rejects(localVault.importEnvelope(envelope), /Unlock it first/);
  await localVault.unlockWithSecurityKey(await localVault.loadForUnlock(), RP_ID);
  const result = await localVault.importEnvelope(envelope);
  assert.deepEqual([result.result, result.divergent, result.added], ['merged', true, 1]);
  const state = await localVault.current();
  assert.deepEqual(state.payload.entries.map((e) => e.issuer), ['Shared', 'Local', 'Remote']);
  assert.deepEqual(state.payload.entries[0].domains, ['local.example']);
  assert.equal(state.envelope.slots[0].label, 'Local key');
});

test('local storage budgets history and reports a committed rotation after a cache failure', async () => {
  const { localVault, enroll } = setup();
  const area = ext().storage.local;
  await localVault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  const fileSize = (await localVault.exportFile()).bytes.length;
  area.QUOTA_BYTES = 128 * 1024 + 3 * fileSize;
  await localVault.mutate('prune', () => {});
  assert.equal((await localVault.listVersions()).length, 1);
  area.QUOTA_BYTES = 128 * 1024;
  await assert.rejects(localVault.mutate('full', () => {}), /available browser storage/);
  assert.equal((await localVault.current()).envelope.version, 2);
  delete area.QUOTA_BYTES;
  const set = area.set;
  area.set = async (data) => {
    if (data['tc.cache']) throw new Error('quota exceeded');
    return set(data);
  };
  const replacement = fmt.newRecoveryCode();
  await assert.rejects(localVault.replaceRecoveryCode(replacement.bytes), /Version 3 was saved.*quota exceeded/);
  assert.equal(await store.getSession(), null);
  assert.equal(await store.getCache(), null);
  area.set = set;
  await localVault.unlockWithRecoveryCode(await localVault.loadForUnlock(), replacement.code);
  assert.equal((await localVault.current()).envelope.version, 3);
});

test('Homefolder fails closed on malformed and truncated listings and verifies unconfirmed writes', async () => {
  const { client, config } = setup();
  const folder = config.folder;
  client.operation = async () => ({});
  await assert.rejects(client.listFilenames(folder), /unexpected shape/);
  client.operation = async () => ({ documents: [], has_more: true });
  await assert.rejects(client.listFilenames(folder), /incomplete/);
  client.operation = async () => ({ documents: [], next_cursor: 'repeat' });
  await assert.rejects(client.listFilenames(folder), /repeated cursor/);
  let n = 0;
  client.operation = async () => ({ documents: [], next_cursor: String(++n) });
  await assert.rejects(client.listFilenames(folder), /incomplete/);
  const name = fmt.filenameForVersion(1);
  client.fetch = async () => Response.json({ status: 'created', path: folder + '/extra-' + name });
  await assert.rejects(client.createFinal(folder, name, utf8('test')), /different name/);
  client.fetch = async () => Response.json({ status: 'accepted', path: 'other/' + name });
  await assert.rejects(client.createFinal(folder, name, utf8('test')), /different name/);
  client.fetch = async () => Response.json({ status: 'accepted' });
  client.readDocument = async () => ({ content: utf8('other') });
  await assert.rejects(client.createFinal(folder, name, utf8('test')), /verify/);
  client.readDocument = async () => ({ content: utf8('test') });
  assert.equal(await client.createFinal(folder, name, utf8('test')), 'accepted');
});

test('offline export needs consent and never hides a rollback', async () => {
  const { vault, enroll, server } = setup();
  await vault.createVault({ keys: [enroll()], recoveryCodeBytes: fmt.newRecoveryCode().bytes });
  await vault.addEntries([entry('B')]);
  server.offline = true;
  await store.lock();
  const originalDate = '2024-01-01T00:00:00.000Z';
  await ext().storage.local.set({ 'tc.cache': { ...await store.getCache(), cachedAt: originalDate } });
  await vault.unlockWithSecurityKey(await vault.loadForUnlock(), RP_ID);
  assert.equal(await vault.exportLatest(() => false), null);
  const file = await vault.exportLatest(({ version, cachedAt }) => version === 2 && cachedAt === originalDate);
  assert.equal(parseVaultFile(file.bytes).version, 2);
  server.offline = false;
  server.files.delete('secrets/totp/' + fmt.filenameForVersion(2));
  await assert.rejects(vault.exportLatest(() => assert.fail('must not offer a cached export')), RollbackError);
});

test('mixed relying parties allow explicit browser-only selection without retrying cancellation', async () => {
  const { evaluatePrf, localRpIds } = await import('../src/lib/webauthn.js');
  await withFakeWebauthn([], async (calls) => {
    const { vault } = setup();
    const envelope = { slots: localRpIds().map((rp_id, i) => ({
      rp_id, type: 'fido2-prf', credential_id: toBase64Url(Uint8Array.of(i)), prf_salt: toBase64Url(new Uint8Array(32)),
    })) };
    const get = navigator.credentials.get;
    navigator.credentials.get = async (options) => {
      if (options.publicKey.rpId !== FF_HOST) throw new DOMException('cancelled', 'NotAllowedError');
      return get(options);
    };
    await assert.rejects(evaluatePrf(envelope.slots), { name: 'NotAllowedError' });
    assert.equal(calls.length, 0);
    const result = await evaluatePrf(vault.usableKeySlots(envelope, [FF_HOST]));
    assert.equal(result.slot.rp_id, FF_HOST);
    assert.deepEqual(calls, [['get', FF_HOST]]);
  });
});
