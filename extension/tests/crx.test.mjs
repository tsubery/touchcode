import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { packCrx, verifyCrx } from '../scripts/crx.mjs';

const pem = () => generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' });

test('a packed CRX verifies, carries the zip unchanged, and gets the ID of its key', () => {
  const zip = Buffer.from('PK\x03\x04 not really a zip, but the packer does not look inside');
  const crx = packCrx(zip, pem());
  assert.equal(crx.subarray(0, 4).toString(), 'Cr24');
  assert.equal(crx.readUInt32LE(4), 3);
  const { id, zip: inside } = verifyCrx(crx);
  assert.match(id, /^[a-p]{32}$/);
  assert.ok(inside.equals(zip));
});

test('a changed byte anywhere in a CRX is caught', () => {
  const crx = packCrx(Buffer.from('PK\x03\x04 payload'), pem());
  const tamperedZip = Buffer.from(crx);
  tamperedZip[tamperedZip.length - 1] ^= 1;
  assert.throws(() => verifyCrx(tamperedZip), /bad signature/);
  const otherKey = packCrx(Buffer.from('PK\x03\x04 payload'), pem());
  const swapped = Buffer.concat([otherKey.subarray(0, 12 + otherKey.readUInt32LE(8)), Buffer.from('PK\x03\x04 other')]);
  assert.throws(() => verifyCrx(swapped), /bad signature/);
});
