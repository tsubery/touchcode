// QR code test images made from the module grids in tests/fixtures/qr-*.txt
// (first line "# <encoded text>", then rows of '#' dark and '.' light).
import { readFileSync } from 'node:fs';
import { deflateSync } from 'node:zlib';

export function loadQrFixture(name) {
  const [header, ...rows] = readFileSync(new URL(`fixtures/${name}.txt`, import.meta.url), 'utf8').trim().split('\n');
  return { text: header.replace(/^# /, ''), grid: rows.map((r) => [...r].map((c) => c === '#')) };
}

// Grayscale pixels (0 dark, 255 light), the code centred with a quiet zone.
export function rasterize(grid, { scale = 8, width, height } = {}) {
  const side = grid.length * scale;
  width ??= side + 8 * scale;
  height ??= width;
  const x0 = Math.floor((width - side) / 2), y0 = Math.floor((height - side) / 2);
  const gray = new Uint8Array(width * height).fill(255);
  for (let y = 0; y < side; y++) {
    for (let x = 0; x < side; x++) {
      if (grid[Math.floor(y / scale)][Math.floor(x / scale)]) gray[(y0 + y) * width + x0 + x] = 0;
    }
  }
  return { width, height, gray };
}

export function toRgba({ width, height, gray }) {
  const data = new Uint8ClampedArray(width * height * 4);
  gray.forEach((v, i) => data.set([v, v, v, 255], i * 4));
  return { width, height, data };
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (const b of buf) {
    crc ^= b;
    for (let k = 0; k < 8; k++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, 'latin1');
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

export function toPng({ width, height, gray }) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth; colour type 0 (grayscale) and the rest stay 0
  const rows = Buffer.alloc((width + 1) * height);
  for (let y = 0; y < height; y++) rows.set(gray.subarray(y * width, (y + 1) * width), y * (width + 1) + 1);
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), pngChunk('IHDR', ihdr), pngChunk('IDAT', deflateSync(rows)), pngChunk('IEND', Buffer.alloc(0))]);
}

// A still video for Chromium's --use-file-for-fake-video-capture.
export function toY4m({ width, height, gray }, frames = 2) {
  const chroma = Buffer.alloc((width / 2) * (height / 2) * 2, 128);
  const frame = Buffer.concat([Buffer.from('FRAME\n'), Buffer.from(gray), chroma]);
  return Buffer.concat([Buffer.from(`YUV4MPEG2 W${width} H${height} F10:1 Ip A1:1 C420jpeg\n`), ...Array(frames).fill(frame)]);
}
