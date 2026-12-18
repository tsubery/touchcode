// X25519 (RFC 7748) and the Ed25519-to-Montgomery conversion that age's
// ssh-ed25519 recipients need. BigInt, so not constant time: it only ever
// runs with a fresh ephemeral scalar that encrypts one message, then is dropped.
import { assert, assertBytes } from './assert.js';

const P = (1n << 255n) - 19n;
const A24 = 121665n;
// Edwards curve constant d = -121665/121666.
const D = (P - ((121665n * inv(121666n)) % P)) % P;

function mod(a) {
  const r = a % P;
  return r < 0n ? r + P : r;
}

function pow(base, exp) {
  let result = 1n;
  base = mod(base);
  for (; exp > 0n; exp >>= 1n, base = (base * base) % P) {
    if (exp & 1n) result = (result * base) % P;
  }
  return result;
}

function inv(a) {
  return pow(a, P - 2n);
}

function decodeLE(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function encodeLE(n) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
}

export function x25519(scalar, u) {
  assertBytes(scalar, 'X25519 scalar', 32);
  assertBytes(u, 'X25519 u-coordinate', 32);
  const k = Uint8Array.from(scalar);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  const kn = decodeLE(k);
  const uBytes = Uint8Array.from(u);
  uBytes[31] &= 127;
  const x1 = mod(decodeLE(uBytes));
  let [x2, z2, x3, z3, swap] = [1n, 0n, x1, 1n, 0n];
  for (let t = 254n; t >= 0n; t--) {
    const bit = (kn >> t) & 1n;
    swap ^= bit;
    if (swap) [x2, x3, z2, z3] = [x3, x2, z3, z2];
    swap = bit;
    const a = x2 + z2, aa = (a * a) % P, b = x2 - z2, bb = mod(b * b), e = mod(aa - bb);
    const c = x3 + z3, d = x3 - z3, da = mod(d * a), cb = mod(c * b);
    x3 = mod((da + cb) ** 2n);
    z3 = mod(x1 * (da - cb) ** 2n);
    x2 = (aa * bb) % P;
    z2 = mod(e * (aa + A24 * e));
  }
  if (swap) [x2, z2] = [x3, z3];
  return encodeLE((x2 * inv(z2)) % P);
}

const BASE_POINT = encodeLE(9n);

export function x25519Base(scalar) {
  return x25519(scalar, BASE_POINT);
}

// u = (1 + y) / (1 - y), after checking the key decodes to a curve point.
export function ed25519ToX25519(publicKey) {
  assertBytes(publicKey, 'Ed25519 public key', 32);
  const yBytes = Uint8Array.from(publicKey);
  yBytes[31] &= 127;
  const y = decodeLE(yBytes);
  assert(y < P, 'Ed25519 public key is not canonical');
  const y2 = (y * y) % P;
  const x2 = mod((y2 - 1n) * inv(mod(D * y2 + 1n)));
  assert(x2 === 0n || pow(x2, (P - 1n) / 2n) === 1n, 'Ed25519 public key is not a point on the curve');
  assert(y !== 1n, 'Ed25519 public key is the identity point');
  return encodeLE(mod((1n + y) * inv(mod(1n - y))));
}
