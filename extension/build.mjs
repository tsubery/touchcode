#!/usr/bin/env node
// Builds dist/chrome and dist/firefox (+ zips) from src/.
//   node build.mjs            build both
//   node build.mjs --no-zip   skip zips
// No dependencies beyond Node 20+.
import { createHash, generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';
import { SHARED_RP_ORIGIN_PATTERN } from './src/lib/webauthn.js';

const root = dirname(fileURLToPath(import.meta.url));
const src = join(root, 'src');
const dist = join(root, 'dist');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const log = (...a) => console.log('[build]', ...a);
const assert = (c, m) => {
  if (!c) throw new Error(`build assertion failed: ${m}`);
};

// ---- pinned Chrome extension ID -------------------------------------------
// The manifest "key" (public key only) fixes the unpacked extension's ID in
// every install, which keeps the sign-in redirect URL (<id>.chromiumapp.org)
// stable and lets keys enrolled under the extension ID (the WebAuthn fallback)
// work in every Chrome. The private key is not needed for unpacked loading and
// is discarded.
const keyFile = join(root, 'chrome-public-key.txt');
if (!existsSync(keyFile)) {
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  writeFileSync(keyFile, publicKey.export({ type: 'spki', format: 'der' }).toString('base64') + '\n');
  log('generated new Chrome public key', keyFile);
}
const chromeKey = readFileSync(keyFile, 'utf8').trim();
const chromeId = [...createHash('sha256').update(Buffer.from(chromeKey, 'base64')).digest('hex').slice(0, 32)]
  .map((h) => String.fromCharCode('a'.charCodeAt(0) + parseInt(h, 16)))
  .join('');
assert(/^[a-p]{32}$/.test(chromeId), 'chrome id');

// ---- icons (tiny PNG encoder, no deps) --------------------------------------
function crc32(buf) {
  let c, crc = 0xffffffff;
  for (const b of buf) {
    c = (crc ^ b) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function icon(size) {
  // Blue rounded square with a white keyhole.
  const rows = [];
  const r = size * 0.22;
  for (let y = 0; y < size; y++) {
    const row = [0];
    for (let x = 0; x < size; x++) {
      const cx = Math.min(Math.max(x + 0.5, r), size - r), cy = Math.min(Math.max(y + 0.5, r), size - r);
      const inside = Math.hypot(x + 0.5 - cx, y + 0.5 - cy) <= r;
      const dx = (x + 0.5) / size - 0.5, dy = (y + 0.5) / size;
      const hole = Math.hypot(dx, dy - 0.42) < 0.14 || (Math.abs(dx) < 0.06 && dy > 0.42 && dy < 0.74);
      row.push(...(inside ? (hole ? [255, 255, 255, 255] : [47, 91, 211, 255]) : [0, 0, 0, 0]));
    }
    rows.push(Buffer.from(row));
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(Buffer.concat(rows))), chunk('IEND', Buffer.alloc(0))]);
}
const ICON_SIZES = [16, 32, 48, 128];

// ---- manifests -------------------------------------------------------------
const common = {
  manifest_version: 3,
  name: 'Touchcode',
  version: pkg.version,
  description: 'Rolling codes at a touch: two-factor codes from an end-to-end encrypted vault, unlocked with a FIDO2 fingerprint key. Optional encrypted cloud sync.',
  icons: Object.fromEntries(ICON_SIZES.map((s) => [String(s), `icons/icon-${s}.png`])),
  // No default_popup: the toolbar button opens the codes window (background.js).
  action: { default_title: 'Touchcode: get a code', default_icon: Object.fromEntries(ICON_SIZES.map((s) => [String(s), `icons/icon-${s}.png`])) },
  options_ui: { page: 'vault.html', open_in_tab: true },
  // Cloud providers are called over CORS from the extension origin; a provider
  // without CORS needs its API host added here. activeTab+scripting only for Fill.
  permissions: ['storage', 'alarms', 'activeTab', 'scripting', 'identity'],
  // Only a reserved name that never resolves: it lets keys use the shared
  // WebAuthn relying party ID (see SHARED_RP_ID in src/lib/webauthn.js).
  host_permissions: [SHARED_RP_ORIGIN_PATTERN],
  content_security_policy: { extension_pages: "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" },
};

const manifests = {
  chrome: {
    ...common,
    key: chromeKey,
    minimum_chrome_version: '118',
    background: { service_worker: 'background.js', type: 'module' },
  },
  firefox: {
    ...common,
    background: { scripts: ['background.js'], type: 'module' },
    browser_specific_settings: {
      gecko: { id: 'touchcode@tsubery.github.io', strict_min_version: '128.0', data_collection_permissions: { required: ['none'] } },
    },
  },
};

// ---- vendored code ---------------------------------------------------------
// Pinned so that any change to third-party code, accidental or not, fails the build.
const VENDORED = { 'vendor/jsqr/jsQR.js': 'bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859' };
for (const [file, sha256] of Object.entries(VENDORED)) {
  const actual = createHash('sha256').update(readFileSync(join(src, file))).digest('hex');
  assert(actual === sha256, `${file} has SHA-256 ${actual}, expected ${sha256}`);
}

// ---- build -----------------------------------------------------------------
const zip = !process.argv.includes('--no-zip');
rmSync(dist, { recursive: true, force: true });
for (const [target, manifest] of Object.entries(manifests)) {
  const out = join(dist, target);
  mkdirSync(out, { recursive: true });
  cpSync(src, out, { recursive: true });
  mkdirSync(join(out, 'icons'), { recursive: true });
  for (const s of ICON_SIZES) writeFileSync(join(out, 'icons', `icon-${s}.png`), icon(s));
  writeFileSync(join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  log(`built ${target} → ${out}`);
  if (zip) {
    const file = join(dist, `touchcode-${target}-${pkg.version}.zip`);
    execFileSync('zip', ['-qr', file, '.'], { cwd: out });
    log(`zipped ${file}`);
  }
}

log(`Chrome extension ID: ${chromeId}`);
log(`Chrome origin:       chrome-extension://${chromeId}`);
log(`Chrome redirect:     https://${chromeId}.chromiumapp.org/`);
log('Firefox origin:      moz-extension://<random per install> (shown on the vault page)');
writeFileSync(join(dist, 'ids.json'), JSON.stringify({ chromeId, chromeRedirect: `https://${chromeId}.chromiumapp.org/` }, null, 2));
