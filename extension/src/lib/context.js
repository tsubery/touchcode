// Builds the objects every page needs from the saved storage provider.
import { getProvider } from '../providers/index.js';
import { VaultService } from './vault-service.js';
import { evaluatePrf } from './webauthn.js';
import { browserLabel } from './ext.js';
import * as store from './store.js';

export async function loadContext() {
  const config = await store.getConfig();
  const provider = getProvider(config.provider);
  const backend = provider.openBackend(config);
  const vault = new VaultService({ backend, evaluatePrf, deviceLabel: `${browserLabel()} extension` });
  return { config, provider, backend, vault };
}

// Validates through the provider, then makes it the vault's storage. The
// session belongs to the previous storage's vault, so it ends here.
export async function saveStorage(config) {
  getProvider(config.provider).validateConfig(config);
  await store.lock();
  await store.setConfig(config);
}
