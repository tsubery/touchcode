// Reads QR codes from pixels: the browser's BarcodeDetector where it reads QR
// codes (not in Firefox, nor Chrome on Linux or Windows), otherwise the
// vendored jsQR in qr-worker.js.
import { assert } from './assert.js';
import { createLogger } from './log.js';

const log = createLogger('qr');
const MAX_SIDE = 1600;
let detector;
let worker = null;
let nextId = 0;
const pending = new Map();

async function nativeDetector() {
  if (detector === undefined) {
    detector = null;
    try {
      if ('BarcodeDetector' in globalThis && (await BarcodeDetector.getSupportedFormats()).includes('qr_code')) {
        detector = new BarcodeDetector({ formats: ['qr_code'] });
      }
    } catch (err) {
      log.debug('BarcodeDetector unavailable', err?.message);
    }
    log.debug('QR decoder', { native: !!detector });
  }
  return detector;
}

function decodeInWorker(imageData) {
  if (!worker) {
    worker = new Worker(new URL('../qr-worker.js', import.meta.url));
    worker.onmessage = ({ data }) => {
      pending.get(data.id)?.resolve(data.text);
      pending.delete(data.id);
    };
    worker.onerror = (event) => {
      for (const p of pending.values()) p.reject(new Error(`QR decoder failed: ${event.message ?? 'worker error'}`));
      pending.clear();
      worker = null;
    };
  }
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    const copy = imageData.data.slice().buffer;
    worker.postMessage({ id, width: imageData.width, height: imageData.height, data: copy }, [copy]);
  });
}

// Returns the QR code's text, or null when there is none.
export async function decodeQr(imageData) {
  const native = await nativeDetector();
  if (native) return (await native.detect(imageData))[0]?.rawValue ?? null;
  return decodeInWorker(imageData);
}

// Pixels of an image or video frame, scaled down so decoding stays quick.
export function pixelsOf(source, width, height) {
  assert(width > 0 && height > 0, 'image has no size');
  const scale = Math.min(1, MAX_SIDE / Math.max(width, height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const g = canvas.getContext('2d', { willReadFrequently: true });
  g.drawImage(source, 0, 0, canvas.width, canvas.height);
  return g.getImageData(0, 0, canvas.width, canvas.height);
}

export async function decodeQrFile(file) {
  let bitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    assert(false, 'That file is not an image this browser can read.');
  }
  try {
    return await decodeQr(pixelsOf(bitmap, bitmap.width, bitmap.height));
  } finally {
    bitmap.close();
  }
}
