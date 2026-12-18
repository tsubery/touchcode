import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { loadQrFixture, rasterize, toRgba } from './qr-fixtures.mjs';
import { parseOtpauthUri } from '../src/lib/otpauth.js';

const src = new URL('../src/', import.meta.url);

// Runs src/qr-worker.js as a classic worker would, with its importScripts.
function loadWorker() {
  const replies = [];
  const context = vm.createContext({});
  context.self = context;
  context.postMessage = (m) => replies.push(m);
  context.importScripts = (...files) => files.forEach((f) => vm.runInContext(readFileSync(new URL(f, src), 'utf8'), context, { filename: f }));
  vm.runInContext(readFileSync(new URL('qr-worker.js', src), 'utf8'), context, { filename: 'qr-worker.js' });
  return (id, { width, height, data }) => {
    context.onmessage({ data: { id, width, height, data: data.buffer } });
    return { ...replies.pop() };
  };
}

test('vendored jsQR is the audited copy', () => {
  const sha = createHash('sha256').update(readFileSync(new URL('vendor/jsqr/jsQR.js', src))).digest('hex');
  assert.equal(sha, 'bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859');
});

test('the QR worker decodes otpauth codes, inverted ones too, and answers null without one', () => {
  const decode = loadWorker();
  for (const name of ['qr-example', 'qr-second']) {
    const { text, grid } = loadQrFixture(name);
    assert.deepEqual(decode(1, toRgba(rasterize(grid))), { id: 1, text });
    assert.ok(parseOtpauthUri(text).secret);
    // Small and off-centre in a large frame, as from a webcam.
    assert.deepEqual(decode(2, toRgba(rasterize(grid, { scale: 4, width: 640, height: 480 }))), { id: 2, text });
    const inverted = rasterize(grid);
    inverted.gray = inverted.gray.map((v) => 255 - v);
    assert.deepEqual(decode(3, toRgba(inverted)), { id: 3, text });
  }
  const blank = { width: 200, height: 200, gray: new Uint8Array(200 * 200).map((_, i) => ((i * 2654435761) >>> 24) & 0xff) };
  assert.deepEqual(decode(4, toRgba(blank)), { id: 4, text: null });
  assert.deepEqual(decode(5, { width: 2, height: 2, data: new Uint8ClampedArray(3) }), { id: 5, text: null }, 'malformed input is not an error');
});
