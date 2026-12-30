// Vault lifecycle on top of a storage backend (see src/providers/): create,
// load, unlock, refresh, append-only saves with conflict retry and rollback
// detection, and import/export of whole encrypted vault files.
//
// Storage model (docs/VAULT-FORMAT.md): every save creates a new immutable
// file vault.<version>.bin with an exact filename. Two devices racing for the
// same version get a conflict; the loser re-reads the latest version and
// re-applies its change on top, so no change is ever silently lost.
import { assert, assertBytes, assertString } from './assert.js';
import { randomBytes, sha256, toBase64Url, utf8 } from './bytes.js';
import { selectForSite, subdomainChoices } from './domain.js';
import { DecryptionError, DEK_BYTES } from './crypto.js';
import { BackendConflictError, BackendError, BackendOfflineError } from '../providers/errors.js';
import { createLogger } from './log.js';
import * as store from './store.js';
import { ageEncryptToSsh } from './age.js';
import { parseSshPublicKey } from './ssh.js';
import {
  CODE_SLOT_TYPES,
  epochOf,
  filenameForVersion,
  headerOf,
  makeRekey,
  makeSlot,
  openEnvelope,
  newRecoveryCode,
  parseEnvelope,
  parseRecoveryCode,
  replacesKey,
  resealSlot,
  sealEnvelope,
  serializeEnvelope,
  slotPublicKey,
  unwrapDek,
  versionFromFilename,
  FORMAT,
  FORMAT_VERSION,
  MAX_SLOTS,
  MAX_VAULT_FILE_BYTES,
} from './vault-format.js';

const log = createLogger('vault');
const MAX_SAVE_ATTEMPTS = 5;
export const MAX_IMPORT_BYTES = MAX_VAULT_FILE_BYTES;
export const MAX_KEY_NAME = 64;

export class RollbackError extends Error {
  constructor(found, highest) {
    super(`The storage returned vault version ${found}, but this browser has already seen version ${highest} there. Someone may have hidden newer versions. Refusing to continue.`);
    this.name = 'RollbackError';
    this.found = found;
    this.highest = highest;
  }
}

// A newer version exists but this browser can't read it. Falling back to an
// older one would drop its changes, so this stops like a rollback does.
export class UnreadableVersionError extends RollbackError {
  constructor(unreadable, found, highest) {
    super(found, highest);
    this.name = 'UnreadableVersionError';
    this.message = `Vault version ${unreadable.version} is in the storage, but this browser cannot read it (${unreadable.error}). Refusing to fall back to version ${found}, which would lose newer changes. Update Touchcode; the newer version is still stored.`;
    this.unreadable = unreadable;
  }
}

// A write already succeeded. Retrying it could repeat a revocation or
// replace a recovery code a second time.
export class CommittedSaveError extends Error {
  constructor(version, cause) {
    super(`Version ${version} was saved, but the local session or cache could not be updated. Unlock again and check the saved version before retrying. ${cause.message}`, { cause });
    this.name = 'CommittedSaveError';
  }
}

async function fingerprint(envelope) {
  return toBase64Url(await sha256(serializeEnvelope(envelope)));
}

export class NoVaultError extends Error {
  constructor() {
    super('No vault exists in this storage yet.');
    this.name = 'NoVaultError';
  }
}

// The file needs a key or code of its own: it is another vault, or this one
// from before or after its data key was replaced.
export class ForeignVaultError extends Error {
  constructor(sameVault) {
    super(sameVault
      ? 'This file was saved before or after a key was revoked or the recovery code was replaced. The recovery code it had then is needed to read it.'
      : 'This file is a different vault. Its recovery code is needed to read its codes.');
    this.name = 'ForeignVaultError';
  }
}

// Another browser replaced the data key, so the unlocked one is of no more use.
export class VaultRekeyedError extends Error {
  constructor() {
    super('A key was revoked or the recovery code was replaced in another browser, which locked this one. Unlock again, then redo your last change.');
    this.name = 'VaultRekeyedError';
  }
}

export function validateKeyName(label) {
  assertString(label, 'key name', { min: 1, max: MAX_KEY_NAME });
  assert(label.trim() === label && label.length > 0, 'Key names cannot start or end with spaces.');
  return label;
}

export function exportFilename(envelope) {
  return `touchcode-vault-${envelope.vault_id.slice(0, 8)}-v${envelope.version}.json`;
}

// Accepts the bytes of an exported file (or of any vault.<N>.bin).
export function parseVaultFile(bytes) {
  assertBytes(bytes, 'vault file');
  assert(bytes.length <= MAX_IMPORT_BYTES, 'That file is too large to be a Touchcode vault.', { length: bytes.length });
  return parseEnvelope(bytes);
}

// Entries of `imported` that `payload` lacks, by id or by secret (the same
// account exported from another vault has a different id).
function missingEntries(payload, imported) {
  const ids = new Set(payload.entries.map((e) => e.id));
  const secrets = new Set(payload.entries.filter((e) => !e.deleted).map((e) => e.secret));
  const out = [];
  for (const entry of imported.entries) {
    if (entry.deleted || ids.has(entry.id) || secrets.has(entry.secret)) continue;
    secrets.add(entry.secret);
    out.push(structuredClone(entry));
  }
  return out;
}

function fido2Base({ credentialId, rpId, label, prfSalt }) {
  return { type: 'fido2-prf', label: validateKeyName(label), rp_id: rpId, credential_id: toBase64Url(credentialId), prf_salt: toBase64Url(prfSalt) };
}

// In the payload rather than the slot: slots are not encrypted, and which key
// model someone owns is nobody else's business.
function rememberModel(payload, slot, key) {
  if (key.aaguid) payload.key_models = { ...payload.key_models, [slot.id]: key.aaguid };
}

function rememberPublicKey(payload, slot, publicKey) {
  payload.slot_keys = { ...payload.slot_keys, [slot.id]: publicKey };
}

function forgetSecret(key) {
  key.prfOutput?.fill(0);
  key.prfOutput = null;
  key.prfSalt = null;
}

export class VaultService {
  // evaluatePrf is injected so tests can run without a real security key.
  constructor({ backend, evaluatePrf, deviceLabel = 'browser' }) {
    assert(backend && typeof backend.id === 'string', 'backend required');
    assert(typeof evaluatePrf === 'function', 'evaluatePrf implementation required');
    this.backend = backend;
    this.evaluatePrf = evaluatePrf;
    this.deviceLabel = deviceLabel;
  }

  // Remote versions, newest first. Unrelated filenames are ignored.
  async listVersions() {
    const names = await this.backend.list();
    const versions = names
      .map((filename) => ({ filename, version: versionFromFilename(filename) }))
      .filter((v) => v.version !== null)
      .sort((a, b) => b.version - a.version);
    const ignored = names.length - versions.length;
    if (ignored) log.warn('ignoring files that are not vault versions', { ignored });
    log.debug('versions', { backend: this.backend.id, count: versions.length, newest: versions[0]?.version ?? null });
    return versions;
  }

  async fetchEnvelope(filename) {
    const envelope = parseEnvelope(await this.backend.read(filename));
    assert(envelope.version === versionFromFilename(filename), 'file name and embedded version disagree', { filename, version: envelope.version });
    return envelope;
  }

  // `skipped` lists newer versions that failed to parse or verify.
  async #checkRollback(envelope, skipped = []) {
    const highest = await store.getHighestSeen(this.backend.id, envelope.vault_id);
    if (envelope.version >= highest) return;
    const unreadable = skipped.find((s) => s.version > envelope.version);
    if (unreadable) throw new UnreadableVersionError(unreadable, envelope.version, highest);
    throw new RollbackError(envelope.version, highest);
  }

  #skip(skipped, v, err, what) {
    const error = err.message.replace(/^Assertion failed: /, '');
    log.error(what, { filename: v.filename, error });
    skipped.push({ version: v.version, error });
  }

  async #committed(envelope, filename, options) {
    try {
      await store.remember(this.backend.id, envelope, filename, options);
    } catch (err) {
      if (options.session) await store.lock(options.session.id, options.session.dekRaw);
      throw new CommittedSaveError(envelope.version, err);
    }
  }

  // The cached envelope, only if it came from this backend.
  async #cache() {
    const cache = await store.getCache();
    return cache?.envelope && cache.backendId === this.backend.id ? cache : null;
  }

  // Newest structurally valid envelope, for the unlock screen (header only is trusted
  // after unlock). Falls back to the encrypted cache when offline.
  async loadForUnlock() {
    try {
      const versions = await this.listVersions();
      if (versions.length === 0) throw new NoVaultError();
      const skipped = [];
      for (const v of versions) {
        try {
          const envelope = await this.fetchEnvelope(v.filename);
          await this.#checkRollback(envelope, skipped);
          assert(epochOf(envelope) >= (await store.getHighestEpoch(this.backend.id, envelope.vault_id)), 'written with a vault key that has been replaced');
          return { envelope, filename: v.filename, source: 'remote' };
        } catch (err) {
          if (err instanceof RollbackError || err instanceof BackendError) throw err;
          this.#skip(skipped, v, err, 'skipping unreadable vault file');
        }
      }
      throw new Error('No readable vault version found in the storage.');
    } catch (err) {
      if (err instanceof BackendOfflineError) {
        const cache = await this.#cache();
        if (cache) {
          log.warn('offline: using cached encrypted vault', { version: cache.version, cachedAt: cache.cachedAt });
          return { envelope: parseEnvelope(cache.envelope), filename: cache.filename, source: 'cache', cachedAt: cache.cachedAt };
        }
      }
      throw err;
    }
  }

  // rpIds: the relying party IDs this browser can use (one or a list).
  usableKeySlots(envelope, rpIds) {
    const ids = [rpIds].flat();
    return envelope.slots.filter((s) => s.type === 'fido2-prf' && ids.includes(s.rp_id));
  }

  // Decrypts the vault for one use, without unlocking it for other pages.
  // A caller can offer an exact binding during this one use. The key stays
  // here until the prompt ends and never starts a settings session.
  async openWithSecurityKey({ envelope, filename, cachedAt }, rpIds, options) {
    const guard = await store.generation();
    const { dekRaw, slot } = await this.#dekFromKey(envelope, rpIds);
    return this.#completeUnlock({ envelope, filename, cachedAt, dekRaw, slotId: slot.id, guard, options });
  }

  async openWithRecoveryCode({ envelope, filename, cachedAt }, code, options) {
    const guard = await store.generation();
    const { dekRaw, slot } = await this.#dekFromRecoveryCode(envelope, code);
    return this.#completeUnlock({ envelope, filename, cachedAt, dekRaw, slotId: slot.id, guard, options });
  }

  async #completeUnlock({ envelope, filename, cachedAt, dekRaw, slotId, guard, options = {}, unlock = false }) {
    try {
      const { hostname, confirmSubdomain, select = hostname ? selectForSite(hostname) : undefined } = options;
      const payload = await openEnvelope(envelope, dekRaw, { select });
      await store.remember(this.backend.id, envelope, filename, {
        guard, cachedAt, unlock: unlock ? { dekRaw, slotId } : null,
      });
      if (hostname && confirmSubdomain && !cachedAt && !payload.withheld) {
        const choices = subdomainChoices(payload.entries, hostname);
        if (choices.length) {
          const id = await confirmSubdomain(choices);
          if (!id) return payload;
          const choice = choices.find((c) => c.id === id);
          assert(choice, 'Choose an account from the suggested list.');
          const saved = await this.#addSubdomain(envelope, dekRaw, guard, choice);
          return await openEnvelope(saved, dekRaw, { select });
        }
      }
      return payload;
    } finally {
      dekRaw.fill(0);
    }
  }

  async #dekFromKey(envelope, rpIds) {
    const slots = this.usableKeySlots(envelope, rpIds);
    assert(slots.length > 0, 'No security key is enrolled for this browser yet. Unlock with the recovery code, then add this browser’s key.');
    const { slot, output } = await this.evaluatePrf(slots);
    return { dekRaw: await unwrapDek({ vaultId: envelope.vault_id, slot, secret: output }), slot };
  }

  async #dekFromRecoveryCode(envelope, code) {
    const secret = parseRecoveryCode(code);
    // An SSH backup decrypts to a code of the same form as the recovery code.
    const slots = envelope.slots.filter((s) => CODE_SLOT_TYPES.includes(s.type));
    assert(slots.length > 0, 'This vault has no active recovery code or SSH key backup.');
    for (const slot of slots) {
      try {
        return { dekRaw: await unwrapDek({ vaultId: envelope.vault_id, slot, secret }), slot };
      } catch (err) {
        if (!(err instanceof DecryptionError)) throw err;
        log.debug('code does not match slot', { slot: slot.id, type: slot.type });
      }
    }
    throw new Error('That code does not match this vault’s recovery code or any SSH key backup.');
  }

  async unlockWithSecurityKey({ envelope, filename, cachedAt }, rpIds) {
    const guard = await store.generation();
    const { dekRaw, slot } = await this.#dekFromKey(envelope, rpIds);
    return this.#completeUnlock({ envelope, filename, cachedAt, dekRaw, slotId: slot.id, guard, unlock: true });
  }

  async unlockWithRecoveryCode({ envelope, filename, cachedAt }, code) {
    const guard = await store.generation();
    const { dekRaw, slot } = await this.#dekFromRecoveryCode(envelope, code);
    return this.#completeUnlock({ envelope, filename, cachedAt, dekRaw, slotId: slot.id, guard, unlock: true });
  }

  // Decrypted view of the cached version. Requires an unlocked session.
  async current() {
    const session = await store.getSession(this.backend.id);
    assert(session, 'vault is locked');
    const cache = await this.#cache();
    assert(cache, 'no cached vault for this storage; unlock again');
    assert(cache.vaultId === session.vaultId, 'cached vault does not match the unlocked vault');
    const envelope = parseEnvelope(cache.envelope);
    const payload = await openEnvelope(envelope, session.dekRaw);
    await store.checkSession(session);
    return { envelope, payload, session };
  }

  // Newest stored version that authenticates with the session key.
  async #latestVerified({ dekRaw, vaultId, id }) {
    const versions = await this.listVersions();
    const maxVersion = versions[0]?.version ?? 0;
    const skipped = [];
    for (const v of versions) {
      let envelope;
      try {
        envelope = await this.fetchEnvelope(v.filename);
        if (envelope.vault_id !== vaultId) {
          log.error('foreign vault file in storage, skipping', { filename: v.filename });
          continue;
        }
        const payload = await openEnvelope(envelope, dekRaw);
        await this.#checkRollback(envelope, skipped);
        assert(epochOf(envelope) >= await store.getHighestEpoch(this.backend.id, vaultId), 'vault key was replaced');
        if (v.version !== maxVersion) log.warn('newest files did not authenticate; using older version', { used: v.version, newest: maxVersion });
        return { envelope, payload, filename: v.filename, maxVersion };
      } catch (err) {
        if (err instanceof RollbackError || err instanceof BackendError) throw err;
        // Skipping this one like junk would save the next version with the old
        // key, giving whatever was revoked its access back.
        if (err instanceof DecryptionError && (await replacesKey(envelope, dekRaw))) {
          await store.lock(id, dekRaw);
          throw new VaultRekeyedError();
        }
        this.#skip(skipped, v, err, 'vault version failed verification, skipping');
      }
    }
    throw new Error('No vault version in the storage could be verified with the unlocked key. Lock the vault and unlock it again.');
  }

  // Pulls the newest verified version into the cache.
  async refresh() {
    const session = await store.getSession(this.backend.id);
    assert(session, 'vault is locked');
    const latest = await this.#latestVerified(session);
    await store.remember(this.backend.id, latest.envelope, latest.filename, { session });
    log.info('refreshed vault', { version: latest.envelope.version });
    return latest;
  }

  async #nextVersion(latest, header, payload, dekRaw) {
    // Compare-and-swap: write exactly "newest filename in the storage + 1" (junk
    // included). If anything was written after our read, that name exists and
    // the create fails with a conflict. Never derive this from locally cached
    // counters: skipping ahead would let a stale page overwrite newer changes.
    const version = latest.maxVersion + 1;
    assert(version > latest.envelope.version, 'next version must be above the base version', { version, base: latest.envelope.version });
    // Authenticated history lets an import prove that it includes our
    // exact version, even if the two locations have independent counters.
    header.ancestors = [await fingerprint(latest.envelope), ...(header.ancestors ?? []).slice(0, 31)];
    header.version = version;
    header.created_at = new Date().toISOString();
    payload.version = version;
    payload.saved_at = header.created_at;
    payload.saved_by = this.deviceLabel;
    return sealEnvelope({ header, dekRaw, payload });
  }

  // Approval applies only to the exact version the user saw. Never retry
  // against a changed account or write a filtered payload back to the vault.
  async #addSubdomain(envelope, dekRaw, guard, choice) {
    const changed = 'The vault changed. Reopen Touchcode to review the domain again.';
    const payload = await openEnvelope(envelope, dekRaw);
    const entry = payload.entries.find((e) => e.id === choice.id);
    entry.domains.push(choice.hostname);
    if (!choice.autofill) (entry.autofill_off ??= []).push(choice.hostname);
    entry.updated_at = new Date().toISOString();
    const latest = { envelope, maxVersion: envelope.version };
    const next = await this.#nextVersion(latest, structuredClone(headerOf(envelope)), payload, dekRaw);
    const filename = filenameForVersion(next.version);
    const [head] = await this.listVersions();
    assert(head?.version === envelope.version, changed);
    assert(await fingerprint(await this.fetchEnvelope(head.filename)) === next.ancestors[0], changed);
    assert(await store.generation() === guard, 'The lock or storage changed. Reopen Touchcode.');
    try {
      await this.backend.createFinal(filename, serializeEnvelope(next));
    } catch (err) {
      if (err instanceof BackendConflictError) throw new Error(changed);
      throw err;
    }
    await this.#committed(next, filename, { guard });
    return next;
  }

  // Applies `change({ header, payload, dekRaw })` on top of the newest version and
  // writes it as the next version. Retries on concurrent writes. newDek: encrypt
  // it with a new data key, dekRaw, which `change` must wrap for the slots.
  async mutate(description, change, { newDek = false, expected } = {}) {
    const session = expected ?? await store.getSession(this.backend.id);
    assert(session, 'vault is locked');
    for (let attempt = 1; attempt <= MAX_SAVE_ATTEMPTS; attempt++) {
      const latest = await this.#latestVerified(session);
      const header = structuredClone(headerOf(latest.envelope));
      const payload = structuredClone(latest.payload);
      const dekRaw = newDek ? randomBytes(DEK_BYTES) : session.dekRaw;
      if (newDek) header.rekey = await makeRekey({ vaultId: header.vault_id, epoch: epochOf(header) + 1, oldDekRaw: session.dekRaw });
      await change({ header, payload, dekRaw });

      const envelope = await this.#nextVersion(latest, header, payload, dekRaw);
      const { version } = envelope;
      const filename = filenameForVersion(version);
      log.info(`saving "${description}"`, { attempt, version });
      await store.checkSession(session);
      try {
        await this.backend.createFinal(filename, serializeEnvelope(envelope));
      } catch (err) {
        if (err instanceof BackendConflictError) {
          log.warn('version conflict, another device saved first; retrying on top of it', { version, attempt });
          continue;
        }
        throw err;
      }
      await this.#committed(envelope, filename, { session, dekRaw });
      return { envelope, payload };
    }
    throw new Error(`Could not save after ${MAX_SAVE_ATTEMPTS} attempts because other devices kept writing. Try again.`);
  }

  // Adds many entries in one version, skipping secrets the vault already has.
  // Returns { added, duplicates } (counts).
  async addEntries(entries, description = 'bulk import') {
    assert(Array.isArray(entries) && entries.length > 0, 'Nothing to import.');
    const session = await store.getSession(this.backend.id);
    assert(session, 'vault is locked');
    if (missingEntries((await this.refresh()).payload, { entries }).length === 0) return { added: 0, duplicates: entries.length };
    let added = [];
    await this.mutate(`${description} (${entries.length})`, ({ payload }) => {
      added = missingEntries(payload, { entries });
      payload.entries.push(...added);
    }, { expected: session });
    log.info('added entries', { added: added.length, duplicates: entries.length - added.length });
    return { added: added.length, duplicates: entries.length - added.length };
  }

  // ---- slot management (vault must be unlocked) ----

  // Wraps the data key for one enrolled key. Costs one touch of that key unless
  // registering it already gave its PRF output. The output stays on `key` until
  // the slot is saved, so a retry does not ask for the same touch again.
  async #keySlot(vaultId, dekRaw, key, onTouch) {
    key.prfSalt ??= randomBytes(32);
    const base = fido2Base(key);
    if (!key.prfOutput) {
      onTouch?.(key.label);
      key.prfOutput = (await this.evaluatePrf([{ ...base, id: 'pending' }])).output;
    }
    const slot = await makeSlot({ vaultId, base, secret: key.prfOutput, dekRaw });
    return { slot, publicKey: await slotPublicKey(slot, key.prfOutput) };
  }

  async addSecurityKeySlot(key) {
    const session = await store.getSession(this.backend.id);
    assert(session, 'vault is locked');
    const { slot, publicKey } = await this.#keySlot(session.vaultId, session.dekRaw, key);
    const saved = await this.mutate(`add key ${slot.label}`, ({ header, payload }) => {
      assert(!header.slots.some((s) => s.credential_id === slot.credential_id), 'This security key is already enrolled for this vault.');
      assert(header.slots.length < MAX_SLOTS, `A vault holds at most ${MAX_SLOTS} keys. Revoke one first.`);
      header.slots.push(slot);
      rememberPublicKey(payload, slot, publicKey);
      rememberModel(payload, slot, key);
    }, { expected: session });
    forgetSecret(key);
    return saved;
  }

  // A backup the private key opens, outside the browser: the slot secret is
  // shown as a code, encrypted to the SSH public key with age. Decrypting it
  // (`age -d -i ~/.ssh/id_ed25519`) gives a code that unlocks like the
  // recovery code. Returns the saved version and the slot.
  async addSshKeySlot(publicKeyText, label) {
    const session = await store.getSession(this.backend.id);
    assert(session, 'vault is locked');
    const key = parseSshPublicKey(publicKeyText);
    const name = validateKeyName((label?.trim() || key.comment.slice(0, MAX_KEY_NAME).trim() || `${key.type} key`));
    const { bytes, code } = newRecoveryCode();
    const age = await ageEncryptToSsh(utf8(`${code}\n`), key);
    const slot = await makeSlot({ vaultId: session.vaultId, base: { type: 'ssh-age', label: name, ssh_key: key.key, age }, secret: bytes, dekRaw: session.dekRaw });
    const publicKey = await slotPublicKey(slot, bytes);
    const saved = await this.mutate(`add SSH key backup ${name}`, ({ header, payload }) => {
      assert(!header.slots.some((s) => s.ssh_key === key.key), 'This SSH key already backs up the vault.');
      assert(header.slots.length < MAX_SLOTS, `A vault holds at most ${MAX_SLOTS} keys. Revoke one first.`);
      header.slots.push(slot);
      rememberPublicKey(payload, slot, publicKey);
    }, { expected: session });
    return { ...saved, slot };
  }

  async renameSlot(slotId, label) {
    validateKeyName(label);
    return this.mutate(`rename slot ${slotId}`, ({ header }) => {
      const slot = header.slots.find((s) => s.id === slotId);
      assert(slot, 'That key is no longer in the vault.');
      slot.label = label;
    });
  }

  // Both revoke by replacing the data key and wrapping the new one for every
  // other slot, which takes no touch and no code.
  async replaceRecoveryCode(recoveryCodeBytes) {
    return this.#replaceDek('replace recovery code', (s) => s.type !== 'recovery-code', recoveryCodeBytes);
  }

  async revokeSlot(slotId) {
    return this.#replaceDek(`revoke slot ${slotId}`, (s) => s.id !== slotId);
  }

  async #replaceDek(description, keep, recoveryCodeBytes) {
    return this.mutate(description, async ({ header, payload, dekRaw }) => {
      const vaultId = header.vault_id;
      const staying = header.slots.filter(keep);
      assert(staying.length < header.slots.length, 'That key is no longer in the vault.');
      const next = [];
      for (const slot of staying) {
        const publicKey = payload.slot_keys?.[slot.id];
        assert(publicKey, `“${slot.label}” has no public key on record, so the vault key cannot be replaced.`);
        next.push({ slot: await resealSlot({ vaultId, slot, publicKey, dekRaw }), publicKey });
      }
      if (recoveryCodeBytes) next.push(await this.#recoverySlot(vaultId, dekRaw, recoveryCodeBytes));
      assert(next.some(({ slot }) => slot.type === 'fido2-prf'), 'Refusing to revoke the last security key.');
      assert(next.some(({ slot }) => slot.type === 'recovery-code'), 'The vault would be left without a recovery code.');

      header.slots = next.map(({ slot }) => slot);
      payload.slot_keys = Object.fromEntries(next.map(({ slot, publicKey }) => [slot.id, publicKey]));
      payload.key_models = Object.fromEntries(Object.entries(payload.key_models ?? {}).filter(([id]) => id in payload.slot_keys));
    }, { newDek: true });
  }

  async #recoverySlot(vaultId, dekRaw, secret) {
    const slot = await makeSlot({ vaultId, base: { type: 'recovery-code', label: 'Recovery code' }, secret, dekRaw });
    return { slot, publicKey: await slotPublicKey(slot, secret) };
  }

  // Stored versions older than the current one. They still open with whatever
  // was revoked since.
  async olderVersions() {
    const { envelope } = await this.current();
    return (await this.listVersions()).filter((v) => v.version < envelope.version);
  }

  // Only for storage that lets this browser delete (backend.remove).
  async deleteOlderVersions() {
    assert(this.backend.remove, `${this.backend.name} does not let Touchcode delete files.`);
    const { envelope } = await this.refresh();
    const older = (await this.listVersions()).filter((v) => v.version < envelope.version);
    await this.backend.remove(older.map((v) => v.filename));
    log.info('deleted older versions', { count: older.length, kept: envelope.version });
    return older.length;
  }

  // ---- creation ----

  // Creates version 1 with every enrolled key. `keys` are { credentialId,
  // rpId, label, prfSalt, prfOutput }, see enrollSecurityKey. onTouch(label)
  // runs before each further touch so the page can say which key.
  async createVault({ keys, recoveryCodeBytes, onTouch }) {
    assert(Array.isArray(keys) && keys.length >= 1 && keys.length < MAX_SLOTS, `Enroll 1 to ${MAX_SLOTS - 1} security keys.`);
    assertBytes(recoveryCodeBytes, 'recovery code', 32);
    const guard = await store.generation();
    const existing = await this.listVersions();
    assert(existing.length === 0, 'A vault already exists in this storage; unlock it instead.');

    const vaultId = toBase64Url(randomBytes(16));
    const dekRaw = randomBytes(DEK_BYTES);
    const made = [];
    for (const key of keys) made.push(await this.#keySlot(vaultId, dekRaw, key, onTouch));
    made.push(await this.#recoverySlot(vaultId, dekRaw, recoveryCodeBytes));
    const slots = made.map(({ slot }) => slot);

    const now = new Date().toISOString();
    const header = { format: FORMAT, format_version: FORMAT_VERSION, vault_id: vaultId, version: 1, created_at: now, slots };
    const payload = { vault_id: vaultId, version: 1, saved_at: now, saved_by: this.deviceLabel, entries: [] };
    for (const { slot, publicKey } of made) rememberPublicKey(payload, slot, publicKey);
    keys.forEach((key, i) => rememberModel(payload, slots[i], key));
    const envelope = await sealEnvelope({ header, dekRaw, payload });
    const filename = filenameForVersion(1);
    assert(await store.generation() === guard, 'The lock or storage changed. Start again.');
    await this.backend.createFinal(filename, serializeEnvelope(envelope));
    keys.forEach(forgetSecret);
    log.info('vault created', { vaultId, keys: keys.length });
    await this.#committed(envelope, filename, { guard, unlock: { dekRaw, slotId: slots[0].id } });
    return { envelope, payload };
  }

  // ---- export / import ----

  async exportLatest(confirmOffline) {
    const session = await store.getSession(this.backend.id);
    assert(session, 'vault is locked');
    try {
      await this.refresh();
    } catch (err) {
      if (!(err instanceof BackendOfflineError)) throw err;
      const cache = await this.#cache();
      if (!cache || !confirmOffline({ version: cache.version, cachedAt: cache.cachedAt })) return null;
    }
    await store.checkSession(session);
    return this.exportFile();
  }

  // The verified current version, as a file that import (or any backend) accepts.
  async exportFile() {
    const { envelope } = await this.current();
    return { filename: exportFilename(envelope), bytes: serializeEnvelope(envelope) };
  }

  // Writes a version file unchanged. Its version number is sealed into the
  // header, so it keeps it; only valid where nothing at or above it exists.
  async #storeAsIs(envelope, newest, session, guard) {
    const highest = await store.getHighestSeen(this.backend.id, envelope.vault_id);
    if (envelope.version < highest) {
      throw new Error(`This storage already had version ${highest} of that vault, so version ${envelope.version} would look like a rollback. Unlock the current vault and import the file to merge its codes instead.`);
    }
    if (epochOf(envelope) < (await store.getHighestEpoch(this.backend.id, envelope.vault_id))) {
      throw new Error('This storage already had a version of that vault from after a key was revoked or the recovery code was replaced, and the file is from before. Unlock the current vault and import the file to merge its codes instead.');
    }
    // A key prompt or file import may have taken minutes. A file with a
    // nonconsecutive version would otherwise skip over a concurrent edit.
    const latest = (await this.listVersions())[0]?.version ?? 0;
    assert(latest === newest, 'The destination changed during import. Review it and try again.');
    if (session) await store.checkSession(session);
    else assert(await store.generation() === guard, 'The lock or storage changed. Try the import again.');
    const filename = filenameForVersion(envelope.version);
    await this.backend.createFinal(filename, serializeEnvelope(envelope));
    log.info('stored imported vault file', { backend: this.backend.id, version: envelope.version });
    return filename;
  }

  // Returns { payload }, with { dekRaw, slot } too if the session's key did not
  // open the file.
  async #openImported(envelope, session, { recoveryCode, rpIds }) {
    const sameVault = envelope.vault_id === session.vaultId;
    if (sameVault) {
      try {
        return { payload: await openEnvelope(envelope, session.dekRaw) };
      } catch (err) {
        if (!(err instanceof DecryptionError)) throw err;
      }
    }
    let found;
    if (recoveryCode) {
      found = await this.#dekFromRecoveryCode(envelope, recoveryCode);
    } else if (rpIds && this.usableKeySlots(envelope, rpIds).length > 0) {
      found = await this.#dekFromKey(envelope, rpIds);
    } else {
      throw new ForeignVaultError(sameVault);
    }
    return { payload: await openEnvelope(envelope, found.dekRaw), dekRaw: found.dekRaw, slot: found.slot };
  }

  // Only fast-forward a nonempty destination when the incoming file is
  // authenticated and descends from its current head. Otherwise merge
  // missing accounts, keeping local settings and credentials intact.
  async importEnvelope(envelope, { recoveryCode, rpIds } = {}) {
    const guard = await store.generation();
    const versions = await this.listVersions();
    const session = await store.getSession(this.backend.id);
    const newest = versions[0]?.version ?? 0;
    const head = versions.length ? (await this.loadForUnlock()).envelope : null;
    const sameVault = head?.vault_id === envelope.vault_id;
    const fastForward = sameVault && head.version === newest && envelope.version > newest &&
      epochOf(envelope) >= epochOf(head) && envelope.ancestors?.includes(await fingerprint(head));
    const cached = fastForward && !session ? await store.getCache() : null;
    // Switching providers while locked can use the verified source cache.
    if (!head || (fastForward && (session || (cached && await fingerprint(cached.envelope) === await fingerprint(envelope))))) {
      const opened = session && sameVault ? await this.#openImported(envelope, session, { recoveryCode, rpIds }) : null;
      const filename = await this.#storeAsIs(envelope, newest, session, guard);
      if (opened) {
        await this.#committed(envelope, filename, { session, dekRaw: opened.dekRaw ?? session.dekRaw, slotId: opened.slot?.id });
      }
      return { result: 'stored', added: 0, vaultId: envelope.vault_id, version: envelope.version };
    }
    if (!session) {
      throw new Error(
        sameVault
          ? `This storage already holds this vault at version ${newest}. Unlock it first, then import the file (version ${envelope.version}) to merge its codes.`
          : 'This storage already holds a different vault. Unlock it first, then import the file to merge its codes.',
      );
    }

    const { payload: imported } = await this.#openImported(envelope, session, { recoveryCode, rpIds });
    await store.checkSession(session);
    const incoming = await fingerprint(envelope);
    const divergent = sameVault && await fingerprint(head) !== incoming && !head.ancestors?.includes(incoming);
    const unchanged = { ...(divergent && { divergent }), result: 'unchanged', added: 0, vaultId: session.vaultId, version: newest };
    if (missingEntries((await this.refresh()).payload, imported).length === 0) return unchanged;
    let added = [];
    const saved = await this.mutate(`import from vault version ${envelope.version}`, ({ payload }) => {
      added = missingEntries(payload, imported);
      payload.entries.push(...added);
    }, { expected: session });
    log.info('merged imported vault', { from: envelope.version, added: added.length });
    return { ...(divergent && { divergent }), result: 'merged', added: added.length, vaultId: saved.envelope.vault_id, version: saved.envelope.version };
  }
}
