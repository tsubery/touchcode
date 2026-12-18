// Cross-browser extension API handle. Firefox exposes promise-based `browser`;
// Chrome MV3's `chrome` APIs also return promises. Tests inject a fake.
let api = globalThis.browser ?? globalThis.chrome ?? null;

export function ext() {
  if (!api) throw new Error('extension APIs are not available in this context');
  return api;
}

export function setExtForTests(fake) {
  api = fake;
}

export function isFirefox() {
  return globalThis.location?.protocol === 'moz-extension:';
}

export function browserLabel() {
  return isFirefox() ? 'Firefox' : 'Chrome';
}
