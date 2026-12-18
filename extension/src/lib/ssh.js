// Parses OpenSSH public keys ("ssh-ed25519 AAAA... comment", as in
// ~/.ssh/id_ed25519.pub or authorized_keys) for use as age recipients.
import { assert, assertString } from './assert.js';
import { fromBase64, sha256, toBase64 } from './bytes.js';

export const SSH_KEY_TYPES = ['ssh-ed25519', 'ssh-rsa'];
const MIN_RSA_BITS = 2048;

function reader(bytes) {
  let off = 0;
  return {
    string() {
      assert(off + 4 <= bytes.length, 'SSH key data is truncated');
      const len = new DataView(bytes.buffer, bytes.byteOffset + off, 4).getUint32(0);
      off += 4;
      assert(off + len <= bytes.length, 'SSH key data is truncated');
      const out = bytes.subarray(off, off + len);
      off += len;
      return out;
    },
    done: () => off === bytes.length,
  };
}

function stripLeadingZeros(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  return bytes.subarray(i);
}

export function b64NoPad(bytes) {
  return toBase64(bytes).replace(/=+$/, '');
}

// The SHA256:... fingerprint ssh-keygen -l prints.
export async function sshFingerprint(wire) {
  return `SHA256:${b64NoPad(await sha256(wire))}`;
}

// Returns { type, wire, key ("<type> <base64>", no comment), comment, ed25519 | rsa: { n, e } }.
export function parseSshPublicKey(text) {
  assertString(text, 'SSH public key', { max: 16384 });
  const parts = text.trim().split(/\s+/);
  // authorized_keys lines may start with options; the key type marks the key.
  const at = parts.findIndex((p) => /^(ssh-|ecdsa-|sk-)/.test(p));
  assert(at >= 0 && parts[at + 1], 'Paste an OpenSSH public key, such as the contents of ~/.ssh/id_ed25519.pub.');
  const type = parts[at];
  assert(SSH_KEY_TYPES.includes(type), `age cannot encrypt to ${type} keys. Use an ssh-ed25519 or ssh-rsa key.`);
  assert(/^[A-Za-z0-9+/]+={0,2}$/.test(parts[at + 1]), 'The SSH public key is not valid base64.');
  const wire = fromBase64(parts[at + 1]);
  const r = reader(wire);
  assert(new TextDecoder().decode(r.string()) === type, 'The SSH key type and its data disagree.');
  const out = { type, wire, key: `${type} ${toBase64(wire)}`, comment: parts.slice(at + 2).join(' ') };
  if (type === 'ssh-ed25519') {
    out.ed25519 = Uint8Array.from(r.string());
    assert(out.ed25519.length === 32, 'Ed25519 public key must be 32 bytes');
  } else {
    const e = stripLeadingZeros(r.string());
    const n = stripLeadingZeros(r.string());
    assert(n.length * 8 >= MIN_RSA_BITS, `RSA keys must be at least ${MIN_RSA_BITS} bits.`);
    out.rsa = { n: Uint8Array.from(n), e: Uint8Array.from(e) };
  }
  assert(r.done(), 'The SSH public key has trailing data.');
  return out;
}
