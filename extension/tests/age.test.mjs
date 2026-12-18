import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHash, diffieHellman, generateKeyPairSync, randomBytes as nodeRandom, createPrivateKey, createPublicKey } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { setLogLevel } from '../src/lib/log.js';
import { chachaOpen, chachaSeal } from '../src/lib/chacha20poly1305.js';
import { ed25519ToX25519, x25519, x25519Base } from '../src/lib/x25519.js';
import { parseSshPublicKey, sshFingerprint } from '../src/lib/ssh.js';
import { ageEncryptToSsh, AGE_ARMOR_RE } from '../src/lib/age.js';
import { utf8 } from '../src/lib/bytes.js';

setLogLevel(process.env.TC_LOG ?? 'silent');
const hex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const u8 = (b) => new Uint8Array(b);

function hasTool(name) {
  try {
    execFileSync('which', [name], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

test('ChaCha20-Poly1305 matches Node for many lengths, and rejects tampering', () => {
  for (const len of [0, 1, 15, 16, 17, 63, 64, 65, 200]) {
    const key = u8(nodeRandom(32));
    const nonce = u8(nodeRandom(12));
    const aad = u8(nodeRandom(len % 7));
    const pt = u8(nodeRandom(len));
    const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    c.setAAD(aad, { plaintextLength: len });
    const expected = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
    const sealed = chachaSeal(key, nonce, pt, aad);
    assert.deepEqual(Buffer.from(sealed), expected, `length ${len}`);
    assert.deepEqual(chachaOpen(key, nonce, sealed, aad), pt);
    sealed[0] ^= 1;
    if (len) assert.throws(() => chachaOpen(key, nonce, sealed, aad), /authentication failed/);
  }
});

test('X25519: RFC 7748 vector and agreement with Node', () => {
  const out = x25519(hex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'), hex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'));
  assert.equal(Buffer.from(out).toString('hex'), 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552');
  for (let i = 0; i < 5; i++) {
    const a = generateKeyPairSync('x25519');
    const b = generateKeyPairSync('x25519');
    const aPriv = u8(Buffer.from(a.privateKey.export({ format: 'jwk' }).d, 'base64url'));
    const bPub = u8(Buffer.from(b.publicKey.export({ format: 'jwk' }).x, 'base64url'));
    assert.deepEqual(Buffer.from(x25519(aPriv, bPub)), diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey }));
    assert.deepEqual(Buffer.from(x25519Base(aPriv)), Buffer.from(a.publicKey.export({ format: 'jwk' }).x, 'base64url'));
  }
});

test('Ed25519 public key converts to the X25519 key of the same private key', () => {
  for (let i = 0; i < 5; i++) {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const seed = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url');
    const scalar = u8(createHash('sha512').update(seed).digest().subarray(0, 32));
    const pub = u8(Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url'));
    assert.deepEqual(ed25519ToX25519(pub), x25519Base(scalar));
  }
  const notOnCurve = new Uint8Array(32);
  notOnCurve[0] = 2; // y = 2 has no x on the curve
  assert.throws(() => ed25519ToX25519(notOnCurve), /not a point on the curve/);
});

test('SSH public key parsing', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tc-ssh-'));
  try {
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'alice@laptop', '-f', join(dir, 'k')]);
    const line = readFileSync(join(dir, 'k.pub'), 'utf8');
    const key = parseSshPublicKey(line);
    assert.equal(key.type, 'ssh-ed25519');
    assert.equal(key.comment, 'alice@laptop');
    assert.equal(key.key, line.split(' ').slice(0, 2).join(' '));
    const expectedFp = execFileSync('ssh-keygen', ['-l', '-f', join(dir, 'k.pub')], { encoding: 'utf8' }).split(' ')[1];
    assert.equal(await sshFingerprint(key.wire), expectedFp);
    // authorized_keys options before the key are skipped.
    assert.equal(parseSshPublicKey(`from="10.0.0.1",no-pty ${line}`).key, key.key);
    execFileSync('ssh-keygen', ['-q', '-t', 'ecdsa', '-N', '', '-f', join(dir, 'e')]);
    assert.throws(() => parseSshPublicKey(readFileSync(join(dir, 'e.pub'), 'utf8')), /cannot encrypt to ecdsa/);
    execFileSync('ssh-keygen', ['-q', '-t', 'rsa', '-b', '1024', '-N', '', '-f', join(dir, 'r')]);
    assert.throws(() => parseSshPublicKey(readFileSync(join(dir, 'r.pub'), 'utf8')), /at least 2048 bits/);
    assert.throws(() => parseSshPublicKey('hello'), /OpenSSH public key/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the real age CLI decrypts what we encrypt to ed25519 and RSA SSH keys', { skip: !hasTool('age') && 'age CLI not installed' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tc-age-'));
  try {
    for (const [type, extra] of [['ed25519', []], ['rsa', ['-b', '3072']]]) {
      execFileSync('ssh-keygen', ['-q', '-t', type, ...extra, '-N', '', '-f', join(dir, type)]);
      const key = parseSshPublicKey(readFileSync(join(dir, `${type}.pub`), 'utf8'));
      const message = `ABCD-EFGH-${type}\n`;
      const armored = await ageEncryptToSsh(utf8(message), key);
      assert.match(armored, AGE_ARMOR_RE);
      writeFileSync(join(dir, `${type}.age`), armored);
      const out = execFileSync('age', ['-d', '-i', join(dir, type), join(dir, `${type}.age`)], { encoding: 'utf8' });
      assert.equal(out, message, type);
      // A different key of the same type cannot decrypt it.
      execFileSync('ssh-keygen', ['-q', '-t', type, ...extra, '-N', '', '-f', join(dir, `${type}-other`)]);
      assert.throws(() => execFileSync('age', ['-d', '-i', join(dir, `${type}-other`), join(dir, `${type}.age`)], { stdio: 'pipe' }));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
