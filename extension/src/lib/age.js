// Encryption to SSH public keys in the age format (age-encryption.org/v1), so
// the standard `age -d -i ~/.ssh/id_ed25519` decrypts it. The private key
// never has to touch the browser.
import { assert, assertBytes } from './assert.js';
import { concat, randomBytes, sha256, toBase64, toBase64Url, utf8 } from './bytes.js';
import { chachaSeal } from './chacha20poly1305.js';
import { ed25519ToX25519, x25519, x25519Base } from './x25519.js';
import { b64NoPad } from './ssh.js';

const ED25519_LABEL = 'age-encryption.org/v1/ssh-ed25519';
const RSA_LABEL = 'age-encryption.org/v1/ssh-rsa';
const CHUNK = 64 * 1024;

async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

// HKDF-SHA-256 for up to 32 bytes, by hand: age needs an empty IKM and empty
// salts, which WebCrypto's HKDF and HMAC key imports may refuse. An empty salt
// means 32 zero bytes (RFC 5869), and HMAC treats both alike.
async function hkdf32(ikm, salt, info) {
  const prk = await hmac(salt.length ? salt : new Uint8Array(32), ikm);
  return hmac(prk, concat(utf8(info), new Uint8Array([1])));
}

async function ed25519Stanza(key, fileKey) {
  const recipient = ed25519ToX25519(key.ed25519);
  const ephemeral = randomBytes(32);
  const share = x25519Base(ephemeral);
  const tweak = await hkdf32(new Uint8Array(), key.wire, ED25519_LABEL);
  const shared = x25519(tweak, x25519(ephemeral, recipient));
  assert(shared.some((b) => b !== 0), 'SSH key produced an all-zero shared secret');
  const wrapKey = await hkdf32(shared, concat(share, recipient), ED25519_LABEL);
  return { args: ['ssh-ed25519', await tag(key.wire), b64NoPad(share)], body: chachaSeal(wrapKey, new Uint8Array(12), fileKey) };
}

async function rsaStanza(key, fileKey) {
  const jwk = { kty: 'RSA', n: toBase64Url(key.rsa.n), e: toBase64Url(key.rsa.e), alg: 'RSA-OAEP-256', ext: true };
  const pub = await crypto.subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP', label: utf8(RSA_LABEL) }, pub, fileKey));
  return { args: ['ssh-rsa', await tag(key.wire)], body };
}

async function tag(wire) {
  return b64NoPad((await sha256(wire)).subarray(0, 4));
}

// Base64 without padding in 64-column lines; the last line is always shorter.
function wrapBody(bytes) {
  const b64 = b64NoPad(bytes);
  const lines = [];
  for (let i = 0; i <= b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return lines.join('\n');
}

function armor(bytes) {
  const lines = toBase64(bytes).match(/.{1,64}/g);
  return `-----BEGIN AGE ENCRYPTED FILE-----\n${lines.join('\n')}\n-----END AGE ENCRYPTED FILE-----\n`;
}

// Encrypts to one parsed SSH key (see ssh.js). Returns the ASCII-armored file.
export async function ageEncryptToSsh(plaintext, key) {
  assertBytes(plaintext, 'plaintext');
  assert(plaintext.length < CHUNK, 'age payloads here fit one chunk');
  const fileKey = randomBytes(16);
  const stanza = key.type === 'ssh-ed25519' ? await ed25519Stanza(key, fileKey) : await rsaStanza(key, fileKey);
  const header = `age-encryption.org/v1\n-> ${stanza.args.join(' ')}\n${wrapBody(stanza.body)}\n---`;
  const mac = await hmac(await hkdf32(fileKey, new Uint8Array(), 'header'), utf8(header));
  const nonce = randomBytes(16);
  const payloadKey = await hkdf32(fileKey, nonce, 'payload');
  const lastChunkNonce = new Uint8Array(12);
  lastChunkNonce[11] = 1;
  const payload = chachaSeal(payloadKey, lastChunkNonce, plaintext);
  return armor(concat(utf8(`${header} ${b64NoPad(mac)}\n`), nonce, payload));
}

export const AGE_ARMOR_RE = /^-----BEGIN AGE ENCRYPTED FILE-----\n[A-Za-z0-9+/=\n]+\n-----END AGE ENCRYPTED FILE-----\n$/;
