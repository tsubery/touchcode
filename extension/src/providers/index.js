// Registry of vault storage providers. The vault service talks only to the
// backend contract in docs/STORAGE-PROVIDERS.md; to add Dropbox, Google Drive
// and so on, implement that contract in its own folder and list it here.
import { assert } from '../lib/assert.js';
import { local } from './local.js';
import { homefolder } from './homefolder/index.js';

export const PROVIDERS = [local, homefolder];
export const DEFAULT_PROVIDER = local.id;

for (const p of PROVIDERS) {
  assert(typeof p.id === 'string' && /^[a-z0-9-]+$/.test(p.id), 'provider id must be lowercase letters, digits or -', { id: p.id });
  for (const fn of ['validateConfig', 'describe', 'openBackend']) assert(typeof p[fn] === 'function', `provider ${p.id} lacks ${fn}()`);
  assert(Array.isArray(p.connectMethods), `provider ${p.id} lacks connectMethods`);
}
assert(new Set(PROVIDERS.map((p) => p.id)).size === PROVIDERS.length, 'duplicate provider ids');

export function getProvider(id) {
  const provider = PROVIDERS.find((p) => p.id === id);
  assert(provider, `unknown storage provider "${id}"`);
  return provider;
}

export function cloudProviders() {
  return PROVIDERS.filter((p) => p.cloud);
}
