// CRX3 packing (Chrome's signed extension package), without dependencies, so
// the release's signing step runs only code from this repository.
// Format: components/crx_file/crx3.proto and crx_creator.cc in Chromium.
//
//   node scripts/crx.mjs <extension.zip> <private-key.pem> <out.crx> [<expected public key file>]
//   node scripts/crx.mjs keygen <private-key.pem>
//       new signing key; also replaces chrome-public-key.txt, so the extension ID changes
//
// The expected public key file holds the base64 SPKI that build.mjs puts in the
// manifest (chrome-public-key.txt). Chrome takes the ID from the signing key and
// replaces the manifest's key with it, so a different key would change the ID.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MAGIC = Buffer.from('Cr24');
const SIGNED_PREFIX = Buffer.from('CRX3 SignedData\0');

function varint(n) {
  const out = [];
  while (n > 0x7f) {
    out.push((n & 0x7f) | 0x80);
    n >>>= 7;
  }
  out.push(n);
  return Buffer.from(out);
}

function field(number, bytes) {
  return Buffer.concat([varint((number << 3) | 2), varint(bytes.length), bytes]);
}

function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
}

export function crxId(spki) {
  return createHash('sha256').update(spki).digest().subarray(0, 16);
}

// The extension ID Chrome derives from the key: the first 32 hex digits, a-p for 0-f.
export function extensionId(spki) {
  return [...crxId(spki).toString('hex')].map((h) => String.fromCharCode(97 + parseInt(h, 16))).join('');
}

export function packCrx(zip, privateKeyPem) {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'rsa') throw new Error('Chrome extension keys are RSA');
  const spki = createPublicKey(key).export({ type: 'spki', format: 'der' });
  const signedHeaderData = field(1, crxId(spki)); // SignedData { crx_id }
  const signature = sign('sha256', Buffer.concat([SIGNED_PREFIX, u32(signedHeaderData.length), signedHeaderData, zip]), key);
  // CrxFileHeader { sha256_with_rsa = 2: { public_key = 1, signature = 2 }, signed_header_data = 10000 }
  const header = Buffer.concat([field(2, Buffer.concat([field(1, spki), field(2, signature)])), field(10000, signedHeaderData)]);
  return Buffer.concat([MAGIC, u32(3), u32(header.length), header, zip]);
}

function readFields(buf) {
  const fields = [];
  let i = 0;
  const readVarint = () => {
    let n = 0;
    let shift = 0;
    for (;;) {
      const b = buf[i++];
      if (b === undefined) throw new Error('truncated protobuf');
      n += (b & 0x7f) * 2 ** shift;
      if (!(b & 0x80)) return n;
      shift += 7;
    }
  };
  while (i < buf.length) {
    const tag = readVarint();
    if ((tag & 7) !== 2) throw new Error(`unexpected wire type ${tag & 7}`);
    const len = readVarint();
    fields.push({ number: Math.floor(tag / 8), bytes: buf.subarray(i, i + len) });
    i += len;
  }
  return fields;
}

// Parses and verifies a CRX3 the way Chrome does: some RSA proof must come from
// the key whose hash is the signed crx_id, and its signature must check out.
export function verifyCrx(crx) {
  if (!crx.subarray(0, 4).equals(MAGIC) || crx.readUInt32LE(4) !== 3) throw new Error('not a CRX3 file');
  const headerLength = crx.readUInt32LE(8);
  const header = readFields(crx.subarray(12, 12 + headerLength));
  const zip = crx.subarray(12 + headerLength);
  const signedHeaderData = header.find((f) => f.number === 10000)?.bytes;
  if (!signedHeaderData) throw new Error('no signed header data');
  const id = readFields(signedHeaderData).find((f) => f.number === 1)?.bytes;
  const signed = Buffer.concat([SIGNED_PREFIX, u32(signedHeaderData.length), signedHeaderData, zip]);
  for (const proof of header.filter((f) => f.number === 2)) {
    const parts = readFields(proof.bytes);
    const spki = parts.find((f) => f.number === 1)?.bytes;
    const signature = parts.find((f) => f.number === 2)?.bytes;
    if (!spki || !signature || !crxId(spki).equals(id)) continue;
    const publicKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    if (!verify('sha256', signed, publicKey, signature)) throw new Error('bad signature');
    return { id: extensionId(spki), publicKey: spki.toString('base64'), zip };
  }
  throw new Error('no RSA proof for the signed extension ID');
}

function keygen(keyPath) {
  if (!keyPath) throw new Error('usage: node scripts/crx.mjs keygen <private-key.pem>');
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  // 'wx': never overwrite a key that may already be in use.
  writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { flag: 'wx', mode: 0o600 });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const publicKeyFile = join(dirname(fileURLToPath(import.meta.url)), '..', 'chrome-public-key.txt');
  writeFileSync(publicKeyFile, spki.toString('base64') + '\n');
  console.log(`private key: ${keyPath} (keep it secret, and back it up)\npublic key:  ${publicKeyFile}\nextension ID: ${extensionId(spki)}`);
}

async function main([zipPath, keyPath, outPath, expectedKeyPath]) {
  if (zipPath === 'keygen') return keygen(keyPath);
  if (!zipPath || !keyPath || !outPath) throw new Error('usage: node scripts/crx.mjs <extension.zip> <private-key.pem> <out.crx> [<expected public key file>]');
  const crx = packCrx(readFileSync(zipPath), readFileSync(keyPath));
  const { id, publicKey } = verifyCrx(crx);
  if (expectedKeyPath && publicKey !== readFileSync(expectedKeyPath, 'utf8').trim()) {
    throw new Error(`the signing key does not match ${expectedKeyPath}: the package would get extension ID ${id}`);
  }
  writeFileSync(outPath, crx);
  console.log(`${outPath}: extension ID ${id}, ${crx.length} bytes`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
