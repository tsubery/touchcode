// WebAuthn with the PRF extension (the browser-level wrapper around CTAP2
// hmac-secret). The relying party ID is SHARED_RP_ID where the browser allows
// it, so one enrollment works in every browser; otherwise the page's own host.
import { assert, assertBytes } from './assert.js';
import { equalBytes, fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from './bytes.js';
import { ext, isFirefox } from './ext.js';
import { createLogger } from './log.js';

const log = createLogger('webauthn');
const TIMEOUT_MS = 120_000;
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

// Chrome (ExtensionCanAssertRpId in chrome_web_authentication_delegate.cc;
// verified with Chromium 160) and Firefox 150+ (bug 1956484,
// ExtensionCanClaimRpId in dom/webauthn/WebAuthnUtil.cpp) let an extension page
// claim a non-public-suffix domain it has host permission for. .invalid never
// resolves (RFC 6761), so no website can claim it; any extension with access
// to it can, which is why the vault also needs user verification.
// Older Firefox (verified: 147) allows only the page's own host, the
// per-install UUID. Refusals are a SecurityError raised before any key is
// asked, so trying SHARED_RP_ID first costs nothing.
export const SHARED_RP_ID = 'touchcode.invalid';
export const SHARED_RP_ORIGIN_PATTERN = `https://${SHARED_RP_ID}/*`;

// The page's own relying party ID: the extension ID in Chrome, the install's
// UUID in Firefox. A slot made with it works only in this browser (Chrome:
// every Chrome running this build, since its ID is pinned).
export function ownRpId() {
  const host = globalThis.location?.hostname;
  assert(typeof host === 'string' && host.length > 0, 'cannot determine relying party ID from this page');
  return host;
}

// Relying party IDs this page may use, preferred first. A slot made with any
// of them works in this browser.
export function localRpIds() {
  return [SHARED_RP_ID, ownRpId()];
}

// Runs fn(rpId) for each candidate until one is not refused as a relying party.
async function firstClaimable(rpIds, fn) {
  for (const [i, rpId] of rpIds.entries()) {
    try {
      return await fn(rpId);
    } catch (err) {
      if (err?.name !== 'SecurityError' || i === rpIds.length - 1) throw err;
      log.info('relying party ID refused by the browser, trying the next', { rpId, message: err.message });
    }
  }
  throw new Error('no relying party ID to try');
}

// Must be called synchronously from a click handler: Firefox only shows the
// permission prompt while handling user input. Resolves at once when granted.
// Without this access the browser refuses SHARED_RP_ID and keys fall back to
// ownRpId(). Chrome grants it at install, and a person who withheld it on
// chrome://extensions is not asked again on every key action; Firefox may not
// have granted it yet, so it asks there, which must happen synchronously in a
// click handler (resolves at once when already granted). Returns whether access
// is granted.
export async function requestKeyAccess() {
  const origins = [SHARED_RP_ORIGIN_PATTERN];
  let granted = false;
  try {
    granted = await (isFirefox() ? ext().permissions.request({ origins }) : ext().permissions.contains({ origins }));
  } catch (err) {
    // E.g. a build whose manifest does not declare it.
    log.warn('could not check access to the shared relying party', err?.message);
  }
  if (!granted) log.warn(`no access to ${SHARED_RP_ID}: keys will work only in this browser`);
  return granted;
}

export async function hasKeyAccess() {
  try {
    return await ext().permissions.contains({ origins: [SHARED_RP_ORIGIN_PATTERN] });
  } catch {
    return false;
  }
}

export function webauthnAvailable() {
  return typeof globalThis.PublicKeyCredential === 'function' && !!navigator.credentials?.create;
}

// Turns the browser's DOMException into a message a person can act on.
export function explainWebauthnError(err) {
  const name = err?.name ?? 'Error';
  switch (name) {
    case 'NotAllowedError':
      return 'The security key request was cancelled or timed out. Try again and touch the key when it blinks.';
    case 'InvalidStateError':
      return 'This security key is already enrolled for this vault in this browser. Use a different key.';
    case 'SecurityError':
      return `The browser refused to use a security key here. Keys that work in every browser need Chrome or Edge, or Firefox 150 or newer, and Touchcode must be allowed to access ${SHARED_RP_ID} (its site access settings). (${err.message})`;
    case 'NotSupportedError':
      return 'The security key or browser does not support the required options (PRF / hmac-secret with user verification).';
    default:
      return err?.message ?? String(err);
  }
}

function parseAuthenticatorData(authData) {
  assertBytes(authData, 'authenticatorData');
  assert(authData.length >= 37, 'authenticatorData too short', { length: authData.length });
  return { rpIdHash: authData.subarray(0, 32), flags: authData[32], signCount: new DataView(authData.buffer, authData.byteOffset + 33, 4).getUint32(0) };
}

async function checkAuthenticatorData(authData, rpId) {
  const parsed = parseAuthenticatorData(authData);
  // Chrome hashes the full extension origin ("chrome-extension://<id>") as the
  // effective RP ID for extension pages (verified empirically, Chromium 2026);
  // web pages and possibly other browsers hash the bare RP ID. Accept exactly
  // these two candidates and nothing else.
  const candidates = [rpId, globalThis.location?.origin].filter(Boolean);
  let matched = null;
  for (const candidate of candidates) {
    if (equalBytes(parsed.rpIdHash, await sha256(utf8(candidate)))) matched = candidate;
  }
  assert(matched, 'authenticator data is for a different relying party', { candidates });
  log.debug('rpIdHash matched', { matched });
  assert(parsed.flags & FLAG_UP, 'user presence flag not set');
  assert(parsed.flags & FLAG_UV, 'user verification (fingerprint/PIN) was not performed by the key');
  log.debug('authenticator data ok', { flags: `0x${parsed.flags.toString(16)}`, signCount: parsed.signCount });
  return parsed;
}

function prfBytes(first) {
  const output = new Uint8Array(first instanceof ArrayBuffer ? first : first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength));
  assertBytes(output, 'PRF output', 32);
  return output;
}

// The key's model, as a UUID shared by every key of that model, or null: only
// registration reports it, and the browser or key may blank it. It is not
// attested, so good for display only.
function aaguidOf(authData) {
  if (!(authData[32] & FLAG_AT) || authData.length < 53) return null;
  const hex = [...authData.subarray(37, 53)].map((b) => b.toString(16).padStart(2, '0')).join('');
  return /^0+$/.test(hex) ? null : hex.replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-');
}

// Registers a new credential with PRF enabled. Returns { credentialId, rpId,
// label, aaguid, prfSalt, prfOutput }. prfOutput is null for keys that cannot evaluate
// PRF while registering (it takes CTAP 2.2 hmac-secret-mc); those need one more
// touch, through evaluatePrf with the same salt.
// exclude ([{ rp_id, credential_id (b64url) }], e.g. slots) makes the browser
// refuse a key that already holds one of them, so the same physical key is not
// enrolled twice. A key recognizes only those of the relying party being
// registered, so the others are not sent.
// rpIds: the relying party IDs to try, in order; the default prefers SHARED_RP_ID.
export async function enrollSecurityKey({ label, exclude = [], rpIds = localRpIds() }) {
  assert(webauthnAvailable(), 'WebAuthn is not available in this context');
  return firstClaimable(rpIds, (rpId) => enrollFor(rpId, { label, excludeIds: exclude.filter((c) => c.rp_id === rpId).map((c) => c.credential_id) }));
}

async function enrollFor(rpId, { label, excludeIds }) {
  log.info('enrolling security key', { rpId, label, excluded: excludeIds.length });
  const prfSalt = randomBytes(32);
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: 'Touchcode' },
      user: { id: randomBytes(16), name: 'touchcode', displayName: 'Touchcode vault' },
      challenge: randomBytes(32),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -8 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'cross-platform',
        residentKey: 'discouraged',
        requireResidentKey: false,
        userVerification: 'required',
      },
      excludeCredentials: excludeIds.map((id) => ({ type: 'public-key', id: fromBase64Url(id) })),
      hints: ['security-key'],
      // Only for the AAGUID (aaguidOf): Chrome blanks it otherwise, and mentions
      // this in its dialog. Current Firefox gives it anyway and would ask first.
      attestation: isFirefox() ? 'none' : 'direct',
      timeout: TIMEOUT_MS,
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  assert(cred, 'credential creation returned nothing');
  const ext = cred.getClientExtensionResults?.() ?? {};
  log.debug('creation extension results', { prfEnabled: ext.prf?.enabled });
  assert(ext.prf?.enabled === true, 'This key or browser does not support PRF (hmac-secret). A FIDO2 key with hmac-secret and a current browser are required.');
  const authData = cred.response.getAuthenticatorData ? new Uint8Array(cred.response.getAuthenticatorData()) : null;
  if (authData) await checkAuthenticatorData(authData, rpId);
  const credentialId = new Uint8Array(cred.rawId);
  // hmac-secret gives a different output without user verification, which only
  // the authenticator data proves; without it, ask again rather than risk a
  // slot that never opens.
  const first = authData ? ext.prf.results?.first : null;
  const prfOutput = first ? prfBytes(first) : null;
  log.info('security key enrolled', { credentialIdBytes: credentialId.length, prfAtCreation: !!prfOutput });
  return { credentialId, rpId, label, aaguid: authData && aaguidOf(authData), prfSalt, prfOutput };
}

// Evaluates PRF for one of the given slots. The person picks which key to touch;
// the browser tells us which credential answered. One request serves one
// relying party ID, so slots are tried in groups, in localRpIds() order.
// slots: [{ id, rp_id, credential_id (b64url), prf_salt (b64url) }]
export async function evaluatePrf(slots) {
  assert(webauthnAvailable(), 'WebAuthn is not available in this context');
  assert(Array.isArray(slots) && slots.length > 0, 'no security key slots usable in this browser');
  const order = localRpIds();
  const rpIds = [...new Set(slots.map((s) => s.rp_id))].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  return firstClaimable(rpIds, (rpId) => evaluateFor(rpId, slots.filter((s) => s.rp_id === rpId)));
}

async function evaluateFor(rpId, slots) {
  const byCred = new Map(slots.map((s) => [s.credential_id, s]));
  const prf =
    slots.length === 1
      ? { eval: { first: fromBase64Url(slots[0].prf_salt) } }
      : { evalByCredential: Object.fromEntries(slots.map((s) => [s.credential_id, { first: fromBase64Url(s.prf_salt) }])) };
  log.info('requesting PRF evaluation', { rpId, candidates: slots.length });

  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      rpId,
      allowCredentials: slots.map((s) => ({ type: 'public-key', id: fromBase64Url(s.credential_id), transports: ['usb', 'nfc', 'ble', 'hybrid'] })),
      userVerification: 'required',
      hints: ['security-key'],
      timeout: TIMEOUT_MS,
      extensions: { prf },
    },
  });
  assert(assertion, 'assertion returned nothing');
  await checkAuthenticatorData(new Uint8Array(assertion.response.authenticatorData), rpId);

  const usedId = toBase64Url(new Uint8Array(assertion.rawId));
  const slot = byCred.get(usedId);
  assert(slot, 'the key that answered is not one of the vault slots', { usedIdLength: usedId.length });
  const first = assertion.getClientExtensionResults?.().prf?.results?.first;
  assert(first, 'the browser returned no PRF result; the key may not support hmac-secret');
  const output = prfBytes(first);
  log.info('PRF evaluated', { slot: slot.id });
  return { slot, output };
}
