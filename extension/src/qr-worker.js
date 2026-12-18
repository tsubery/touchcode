// Runs the third-party QR decoder away from the vault page: a worker has no
// extension APIs, so it cannot read the session key, tokens or the vault.
/* global jsQR */
importScripts('vendor/jsqr/jsQR.js');

self.onmessage = ({ data: { id, width, height, data } }) => {
  let text = null;
  try {
    text = jsQR(new Uint8ClampedArray(data), width, height, { inversionAttempts: 'attemptBoth' })?.data ?? null;
  } catch {
    text = null;
  }
  self.postMessage({ id, text });
};
