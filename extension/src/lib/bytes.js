import { assert, assertBytes } from './assert.js';

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

export function utf8(str) {
  assert(typeof str === 'string', 'utf8() expects a string');
  return enc.encode(str);
}

export function fromUtf8(bytes) {
  assertBytes(bytes, 'bytes');
  return dec.decode(bytes);
}

export function randomBytes(n) {
  assert(Number.isInteger(n) && n > 0 && n <= 65536, 'randomBytes length out of range', { n });
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

export function concat(...parts) {
  let total = 0;
  for (const p of parts) {
    assertBytes(p, 'concat part');
    total += p.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function toBase64(bytes) {
  assertBytes(bytes, 'bytes');
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function fromBase64(str) {
  assert(typeof str === 'string', 'fromBase64() expects a string');
  const clean = str.replace(/\s+/g, '');
  assert(/^[A-Za-z0-9+/]*={0,2}$/.test(clean), 'invalid base64');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(str) {
  assert(typeof str === 'string' && /^[A-Za-z0-9_-]*$/.test(str), 'invalid base64url', { length: str?.length });
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  return fromBase64(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
}

export function toHex(bytes) {
  assertBytes(bytes, 'bytes');
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function equalBytes(a, b) {
  assertBytes(a, 'a');
  assertBytes(b, 'b');
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function sha256(bytes) {
  assertBytes(bytes, 'bytes');
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

// Short, non-reversible identifier for logging non-secret blobs (e.g. which
// ciphertext was read). Never use on TOTP secrets.
export async function shortHash(bytes) {
  return toHex((await sha256(bytes)).subarray(0, 6));
}
