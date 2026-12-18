// WebAuthn with the PRF extension (the browser-level wrapper around CTAP2
// hmac-secret). The relying party ID is the extension ID in Chrome and
// FIREFOX_RP_ID in Firefox.
import { assert, assertBytes } from './assert.js';
import { equalBytes, fromBase64Url, randomBytes, sha256, toBase64Url, utf8 } from './bytes.js';
import { ext, isFirefox } from './ext.js';
import { createLogger } from './log.js';

const log = createLogger('webauthn');
const TIMEOUT_MS = 120_000;
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;

// Firefox lets an extension page claim only a dotted, non-public-suffix domain
// it has host permission for (ExtensionCanClaimRpId in Firefox's
// dom/webauthn/WebAuthnUtil.cpp), never its per-install UUID hostname. .invalid
// never resolves (RFC 6761), so no website can claim it. Any Firefox extension
// with access to it can, which is why the vault also needs user verification.
export const FIREFOX_RP_ID = 'touchcode.invalid';
export const FIREFOX_RP_ORIGIN_PATTERN = `https://${FIREFOX_RP_ID}/*`;

export function currentRpId() {
  if (isFirefox()) return FIREFOX_RP_ID;
  const rpId = globalThis.location?.hostname;
  assert(typeof rpId === 'string' && rpId.length > 0, 'cannot determine relying party ID from this page');
  return rpId;
}

// Must be called synchronously from a click handler: Firefox only shows the
// permission prompt while handling user input. Resolves at once when granted.
export async function requestKeyAccess() {
  if (!isFirefox()) return;
  const granted = await ext().permissions.request({ origins: [FIREFOX_RP_ORIGIN_PATTERN] });
  assert(granted, `Firefox needs Touchcode to have access to ${FIREFOX_RP_ID} before it can use security keys. It is a reserved name that no website can use. Allow it when Firefox asks.`);
}

// Whether a key can be used without asking first, e.g. as soon as a page opens.
export async function hasKeyAccess() {
  return !isFirefox() || ext().permissions.contains({ origins: [FIREFOX_RP_ORIGIN_PATTERN] });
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
      return isFirefox()
        ? `Firefox refused the security key request for ${FIREFOX_RP_ID}. Check that Touchcode has access to ${FIREFOX_RP_ID} in about:addons, Touchcode, Permissions. (${err.message})`
        : `This browser does not allow WebAuthn on extension pages with this relying party ID. Chrome/Edge 118+ is required. (${err.message})`;
    case 'NotSupportedError':
      return 'The security key or browser does not support the required options (PRF / hmac-secret with fingerprint).';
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

// Registers a new credential with PRF enabled. Returns its ID.
// excludeCredentialIds (b64url) makes the browser refuse a key that already
// holds one of them, so the same physical key is not enrolled twice.
export async function enrollSecurityKey({ label, excludeCredentialIds = [] }) {
  assert(webauthnAvailable(), 'WebAuthn is not available in this context');
  const rpId = currentRpId();
  log.info('enrolling security key', { rpId, label, excluded: excludeCredentialIds.length });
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
      excludeCredentials: excludeCredentialIds.map((id) => ({ type: 'public-key', id: fromBase64Url(id) })),
      hints: ['security-key'],
      attestation: 'none',
      timeout: TIMEOUT_MS,
      extensions: { prf: {} },
    },
  });
  assert(cred, 'credential creation returned nothing');
  const ext = cred.getClientExtensionResults?.() ?? {};
  log.debug('creation extension results', { prfEnabled: ext.prf?.enabled });
  assert(ext.prf?.enabled === true, 'This key or browser does not support PRF (hmac-secret). A FIDO2 key with hmac-secret and a current browser are required.');
  const authData = cred.response.getAuthenticatorData ? new Uint8Array(cred.response.getAuthenticatorData()) : null;
  if (authData) await checkAuthenticatorData(authData, rpId);
  const credentialId = new Uint8Array(cred.rawId);
  log.info('security key enrolled', { credentialIdBytes: credentialId.length });
  return { credentialId, rpId, label };
}

// Evaluates PRF for one of the given slots. The person picks which key to touch;
// the browser tells us which credential answered.
// slots: [{ id, credential_id (b64url), prf_salt (b64url) }]
export async function evaluatePrf(slots) {
  assert(webauthnAvailable(), 'WebAuthn is not available in this context');
  assert(Array.isArray(slots) && slots.length > 0, 'no security key slots usable in this browser');
  const rpId = currentRpId();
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
  const output = new Uint8Array(first instanceof ArrayBuffer ? first : first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength));
  assertBytes(output, 'PRF output', 32);
  log.info('PRF evaluated', { slot: slot.id });
  return { slot, output };
}
