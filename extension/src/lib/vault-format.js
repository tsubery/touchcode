// Vault file format v1. See docs/VAULT-FORMAT.md for the full specification.
//
// Envelope (UTF-8 canonical JSON, uploaded as opaque bytes):
//   { format, format_version, vault_id, version, created_at, slots, rekey?, payload: {alg, iv, ct} }
// Everything except `payload` is the header. The header is authenticated as
// AES-GCM associated data of the payload, so tampering with slots or the
// version number makes decryption fail.
import { assert, assertBytes, assertInt, assertOneOf, assertString } from './assert.js';
import { equalBytes, fromBase64Url, fromUtf8, randomBytes, toBase64Url, utf8 } from './bytes.js';
import { base32Decode, base32Encode } from './base32.js';
import { DEK_BYTES, hkdfAesKey, hkdfBytes, importDek, open, seal, x25519Agree, x25519KeyPair } from './crypto.js';
import { validateEntry } from './otpauth.js';
import { parseSshPublicKey } from './ssh.js';
import { AGE_ARMOR_RE } from './age.js';
import { createLogger } from './log.js';

const log = createLogger('vault-format');

export const FORMAT = 'touchcode-vault';
export const FORMAT_VERSION = 1;
export const SLOT_TYPES = ['fido2-prf', 'recovery-code', 'ssh-age'];
// Slot types whose secret is typed in as a code (13 groups of 4 base32 characters).
export const CODE_SLOT_TYPES = ['recovery-code', 'ssh-age'];
export const PAD_BLOCK = 1024;
export const MAX_SLOTS = 32;
// Roughly 20,000 codes. Readers and writers must agree on it: a save the
// reader refuses would be skipped, and the vault would fall back to older data.
export const MAX_VAULT_FILE_BYTES = 8 << 20;
const B64URL = /^[A-Za-z0-9_-]+$/;
const FILENAME_RE = /^vault\.(\d{10})\.bin$/;

export function filenameForVersion(version) {
  assertInt(version, 'version', { min: 1, max: 9_999_999_999 });
  return `vault.${String(version).padStart(10, '0')}.bin`;
}

export function versionFromFilename(name) {
  const m = typeof name === 'string' ? FILENAME_RE.exec(name) : null;
  return m ? Number(m[1]) : null;
}

// Deterministic JSON: sorted keys, integers only, no undefined.
export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    assert(Number.isSafeInteger(value), 'canonical JSON allows only safe integers', { value });
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  assert(typeof value === 'object', 'unsupported type in canonical JSON', { type: typeof value });
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((k) => {
      assert(value[k] !== undefined, 'undefined value in canonical JSON', { key: k });
      return `${JSON.stringify(k)}:${canonicalJson(value[k])}`;
    })
    .join(',')}}`;
}

function b64Field(value, name, length, max = 8192) {
  assertString(value, name, { pattern: B64URL, max });
  const bytes = fromBase64Url(value);
  if (length !== undefined) assertBytes(bytes, name, length);
  return bytes;
}

export function validateSlot(slot) {
  assert(slot && typeof slot === 'object', 'slot must be an object');
  assertString(slot.id, 'slot.id', { max: 64, pattern: B64URL });
  assertOneOf(slot.type, 'slot.type', SLOT_TYPES);
  assertString(slot.label, 'slot.label', { min: 0, max: 200 });
  assertString(slot.created_at, 'slot.created_at', { max: 40 });
  b64Field(slot.hkdf_salt, 'slot.hkdf_salt', 32);
  assert(slot.wrap && typeof slot.wrap === 'object', 'slot.wrap must be an object');
  b64Field(slot.wrap.iv, 'slot.wrap.iv', 12);
  b64Field(slot.wrap.ct, 'slot.wrap.ct', DEK_BYTES + 16);
  if (slot.wrap.epk !== undefined) b64Field(slot.wrap.epk, 'slot.wrap.epk', 32);
  if (slot.type === 'fido2-prf') {
    assertString(slot.rp_id, 'slot.rp_id', { max: 253 });
    const credId = b64Field(slot.credential_id, 'slot.credential_id');
    assert(credId.length >= 16 && credId.length <= 1023, 'credential_id length out of range', { length: credId.length });
    b64Field(slot.prf_salt, 'slot.prf_salt', 32);
  }
  if (slot.type === 'ssh-age') {
    assert(parseSshPublicKey(slot.ssh_key).key === slot.ssh_key, 'slot.ssh_key must be "<type> <base64>" without a comment');
    assertString(slot.age, 'slot.age', { max: 8192, pattern: AGE_ARMOR_RE });
  }
}

export function validateHeader(h) {
  assert(h && typeof h === 'object', 'header must be an object');
  assert(h.format === FORMAT, 'not a Touchcode vault file', { format: h.format });
  assert(h.format_version === FORMAT_VERSION, 'unsupported vault format version', { format_version: h.format_version });
  b64Field(h.vault_id, 'vault_id', 16);
  assertInt(h.version, 'version', { min: 1, max: 9_999_999_999 });
  assertString(h.created_at, 'created_at', { max: 40 });
  assert(Array.isArray(h.slots) && h.slots.length >= 1 && h.slots.length <= MAX_SLOTS, 'slots must be 1..32 entries', { count: h.slots?.length });
  if (h.ancestors !== undefined) {
    assert(Array.isArray(h.ancestors) && h.ancestors.length <= 32, 'invalid vault history');
    h.ancestors.forEach((digest) => b64Field(digest, 'ancestor digest', 32));
  }
  if (h.rekey !== undefined) {
    assertInt(h.rekey?.epoch, 'rekey.epoch', { min: 1 });
    b64Field(h.rekey.proof, 'rekey.proof', 32);
  }
  h.slots.forEach(validateSlot);
  const ids = new Set(h.slots.map((s) => s.id));
  assert(ids.size === h.slots.length, 'duplicate slot ids');
}

export function headerOf(envelope) {
  const { payload, ...header } = envelope;
  return header;
}

export function headerAad(header) {
  return utf8(`touchcode-vault/v1/header\n${canonicalJson(header)}`);
}

function slotAad(vaultId, slotId) {
  return utf8(`touchcode-vault/v1/slot\n${vaultId}\n${slotId}`);
}

function kekInfo(type, slotId) {
  return `touchcode-vault/v1/kek/${type}/${slotId}`;
}

// Parses bytes (or an already-parsed object, if a server returned JSON) and
// validates structure. Does NOT prove authenticity; that needs the data key.
export function parseEnvelope(input) {
  let env = input;
  if (input instanceof Uint8Array) {
    let text;
    try {
      text = fromUtf8(input);
      env = JSON.parse(text);
    } catch (err) {
      assert(false, 'vault file is not valid UTF-8 JSON', { error: err?.message, length: input.length });
    }
  }
  validateHeader(headerOf(env));
  assert(env.payload && env.payload.alg === 'A256GCM', 'payload.alg must be A256GCM');
  b64Field(env.payload.iv, 'payload.iv', 12);
  b64Field(env.payload.ct, 'payload.ct', undefined, MAX_VAULT_FILE_BYTES);
  log.debug('parsed envelope', { version: env.version, slots: env.slots.length });
  return env;
}

export function serializeEnvelope(envelope) {
  return utf8(canonicalJson(envelope));
}

// Wraps the data key for a new slot. `secret` is the PRF output (fido2) or the
// recovery code bytes; both are 32 high-entropy bytes, so HKDF is sufficient.
export async function makeSlot({ vaultId, base, secret, dekRaw }) {
  assertBytes(secret, 'slot secret', 32);
  assertBytes(dekRaw, 'data key', DEK_BYTES);
  assertOneOf(base.type, 'slot type', SLOT_TYPES);
  const id = base.id ?? toBase64Url(randomBytes(12));
  const hkdfSalt = randomBytes(32);
  const kek = await hkdfAesKey(secret, hkdfSalt, kekInfo(base.type, id));
  const { iv, ct } = await seal(kek, dekRaw, slotAad(vaultId, id));
  const slot = {
    ...base,
    id,
    created_at: base.created_at ?? new Date().toISOString(),
    hkdf_salt: toBase64Url(hkdfSalt),
    wrap: { iv: toBase64Url(iv), ct: toBase64Url(ct) },
  };
  validateSlot(slot);
  log.info('created key slot', { id, type: slot.type, label: slot.label });
  return slot;
}

// The key pair of a slot, which only its secret can recreate. hkdf_salt goes in,
// so it must never change while the public key is on record.
function slotKeyPair(slot, secret) {
  assertBytes(secret, 'slot secret', 32);
  return hkdfBytes(secret, fromBase64Url(slot.hkdf_salt), `touchcode-vault/v1/x25519/${slot.type}/${slot.id}`).then(x25519KeyPair);
}

export async function slotPublicKey(slot, secret) {
  return toBase64Url((await slotKeyPair(slot, secret)).publicKey);
}

function sealKek(slot, shared, epk, publicKey) {
  return hkdfAesKey(shared, fromBase64Url(slot.hkdf_salt), `touchcode-vault/v1/seal/${slot.type}/${slot.id}/${epk}/${publicKey}`);
}

// Wraps a data key for an existing slot without its secret, to its public key
// (b64url, from slotPublicKey).
export async function resealSlot({ vaultId, slot, publicKey, dekRaw }) {
  assertBytes(dekRaw, 'data key', DEK_BYTES);
  const ephemeral = await x25519KeyPair();
  const epk = toBase64Url(ephemeral.publicKey);
  const kek = await sealKek(slot, await x25519Agree(ephemeral.privateKey, b64Field(publicKey, 'slot public key', 32)), epk, publicKey);
  const { iv, ct } = await seal(kek, dekRaw, slotAad(vaultId, slot.id));
  const resealed = { ...slot, wrap: { epk, iv: toBase64Url(iv), ct: toBase64Url(ct) } };
  validateSlot(resealed);
  return resealed;
}

async function slotKek(slot, secret) {
  if (slot.wrap.epk === undefined) return hkdfAesKey(secret, fromBase64Url(slot.hkdf_salt), kekInfo(slot.type, slot.id));
  const { privateKey, publicKey } = await slotKeyPair(slot, secret);
  return sealKek(slot, await x25519Agree(privateKey, fromBase64Url(slot.wrap.epk)), slot.wrap.epk, toBase64Url(publicKey));
}

// How many times the data key was replaced.
export function epochOf(envelope) {
  return envelope.rekey?.epoch ?? 0;
}

// Shows whoever holds the replaced data key that the vault moved on from it,
// without telling them anything about the new one.
export async function makeRekey({ vaultId, epoch, oldDekRaw }) {
  const proof = await hkdfBytes(oldDekRaw, new Uint8Array(32), `touchcode-vault/v1/rekey/${vaultId}/${epoch}`);
  return { epoch, proof: toBase64Url(proof) };
}

export async function replacesKey(envelope, dekRaw) {
  if (!envelope.rekey) return false;
  const expected = await makeRekey({ vaultId: envelope.vault_id, epoch: envelope.rekey.epoch, oldDekRaw: dekRaw });
  return equalBytes(fromBase64Url(envelope.rekey.proof), fromBase64Url(expected.proof));
}

export async function unwrapDek({ vaultId, slot, secret }) {
  validateSlot(slot);
  assertBytes(secret, 'slot secret', 32);
  const kek = await slotKek(slot, secret);
  const dekRaw = await open(kek, fromBase64Url(slot.wrap.iv), fromBase64Url(slot.wrap.ct), slotAad(vaultId, slot.id));
  assertBytes(dekRaw, 'unwrapped data key', DEK_BYTES);
  log.info('unwrapped data key', { slot: slot.id, type: slot.type });
  return dekRaw;
}

function padPayload(payload) {
  const unpadded = { ...payload, pad: '' };
  const length = utf8(canonicalJson(unpadded)).length;
  const target = Math.ceil(length / PAD_BLOCK) * PAD_BLOCK;
  return { ...payload, pad: ' '.repeat(target - length) };
}

export async function sealEnvelope({ header, dekRaw, payload }) {
  validateHeader(header);
  assert(payload.vault_id === header.vault_id, 'payload vault_id must match header');
  assert(payload.version === header.version, 'payload version must match header');
  assert(Array.isArray(payload.entries), 'payload.entries must be an array');
  payload.entries.forEach(validateEntry);
  const plaintext = utf8(canonicalJson(padPayload(payload)));
  assert(plaintext.length % PAD_BLOCK === 0, 'padding failed', { length: plaintext.length });
  const key = await importDek(dekRaw);
  const { iv, ct } = await seal(key, plaintext, headerAad(header));
  const envelope = { ...header, payload: { alg: 'A256GCM', iv: toBase64Url(iv), ct: toBase64Url(ct) } };
  assert(serializeEnvelope(envelope).length <= MAX_VAULT_FILE_BYTES, 'The vault is too large to save. Delete some codes first.', { plaintextBytes: plaintext.length });
  parseEnvelope(envelope); // never write a version that reading would skip
  log.info('sealed vault', { version: header.version, entries: payload.entries.length, plaintextBytes: plaintext.length });
  return envelope;
}

// select(entries) picks the entries to return; the rest are dropped and only
// counted in payload.withheld (live entries only). The payload is one JSON
// document, so every entry is briefly decoded: dropping them leaves nothing
// that refers to them, and the decrypted bytes are zeroed.
export async function openEnvelope(envelope, dekRaw, { select } = {}) {
  const header = headerOf(envelope);
  validateHeader(header);
  const key = await importDek(dekRaw);
  const plaintext = await open(key, fromBase64Url(envelope.payload.iv), fromBase64Url(envelope.payload.ct), headerAad(header));
  let payload;
  try {
    payload = JSON.parse(fromUtf8(plaintext));
  } finally {
    plaintext.fill(0);
  }
  assert(payload.vault_id === header.vault_id, 'decrypted payload belongs to a different vault');
  assert(payload.version === header.version, 'decrypted payload version does not match header');
  assert(Array.isArray(payload.entries), 'payload.entries must be an array');
  payload.entries.forEach(validateEntry);
  delete payload.pad;
  log.info('opened vault', { version: payload.version, entries: payload.entries.length });
  if (select) {
    const kept = select(payload.entries);
    payload.withheld = payload.entries.filter((e) => !e.deleted && !kept.includes(e)).length;
    payload.entries = kept;
  }
  return payload;
}

export function newRecoveryCode() {
  const bytes = randomBytes(32);
  const code = base32Encode(bytes).match(/.{1,4}/g).join('-');
  return { bytes, code };
}

export function parseRecoveryCode(code) {
  assertString(code, 'recovery code', { max: 200 });
  const bytes = base32Decode(code.replace(/[^A-Za-z2-7]/g, ''));
  assertBytes(bytes, 'recovery code', 32);
  return bytes;
}
