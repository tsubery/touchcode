// RFC 4226 (HOTP) and RFC 6238 (TOTP) on WebCrypto.
import { assert, assertBytes, assertInt, assertOneOf } from './assert.js';

export const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];
const WEBCRYPTO_HASH = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function validateTotpParams({ algorithm, digits, period }) {
  assertOneOf(algorithm, 'algorithm', ALGORITHMS);
  assertInt(digits, 'digits', { min: 6, max: 8 });
  assertInt(period, 'period', { min: 1, max: 300 });
}

export async function hotp(secret, counter, { algorithm = 'SHA1', digits = 6 } = {}) {
  assertBytes(secret, 'secret');
  assert(secret.length >= 10, 'TOTP secret is shorter than 80 bits', { length: secret.length });
  assertInt(counter, 'counter', { min: 0 });
  assertOneOf(algorithm, 'algorithm', ALGORITHMS);
  assertInt(digits, 'digits', { min: 6, max: 8 });

  const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: WEBCRYPTO_HASH[algorithm] }, false, ['sign']);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter), false);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));

  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  const code = (binary % 10 ** digits).toString().padStart(digits, '0');
  assert(code.length === digits, 'generated code has the wrong length');
  return code;
}

export async function totp(secret, { timeMs = Date.now(), period = 30, algorithm = 'SHA1', digits = 6 } = {}) {
  validateTotpParams({ algorithm, digits, period });
  assert(Number.isFinite(timeMs) && timeMs > 0, 'timeMs must be a positive number');
  const seconds = Math.floor(timeMs / 1000);
  const counter = Math.floor(seconds / period);
  const code = await hotp(secret, counter, { algorithm, digits });
  return { code, counter, remainingSeconds: period - (seconds % period) };
}
