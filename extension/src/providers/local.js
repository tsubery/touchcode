// The default provider: vault versions kept in this browser profile's
// extension storage. Nothing leaves the machine; use export or a cloud
// provider for a copy elsewhere.
import { assert, assertBytes, assertString } from '../lib/assert.js';
import { fromBase64, toBase64 } from '../lib/bytes.js';
import { ext } from '../lib/ext.js';
import { createLogger } from '../lib/log.js';
import { BackendConflictError } from './errors.js';

const log = createLogger('local-backend');
const KEY = 'tc.local.files';
// Older versions only matter to rollback detection, which tracks the newest
// version separately; dropping them also retires revoked slots sooner.
export const LOCAL_KEEP_VERSIONS = 10;
const VERSION_RE = /^vault\.(\d{10})\.bin$/;

// Serializes read-modify-write across this extension's pages. Without the Web
// Locks API (Node tests) there is only one caller anyway.
function withLock(fn) {
  const locks = globalThis.navigator?.locks;
  return locks ? locks.request(KEY, fn) : fn();
}

class LocalBackend {
  id = 'local';
  name = 'This browser';

  async #files() {
    const out = await ext().storage.local.get(KEY);
    return out?.[KEY] ?? {};
  }

  async list() {
    return Object.keys(await this.#files());
  }

  async read(filename) {
    const b64 = (await this.#files())[filename];
    assert(typeof b64 === 'string', 'no such file in browser storage', { filename });
    return fromBase64(b64);
  }

  async createFinal(filename, bytes) {
    assertString(filename, 'filename', { max: 255, pattern: /^[A-Za-z0-9._-]+$/ });
    assertBytes(bytes, 'document bytes');
    const b64 = toBase64(bytes);
    await withLock(async () => {
      const files = await this.#files();
      if (filename in files) {
        if (files[filename] === b64) return;
        throw new BackendConflictError(filename);
      }
      files[filename] = b64;
      const versions = Object.keys(files).filter((n) => VERSION_RE.test(n)).sort();
      for (const old of versions.slice(0, Math.max(0, versions.length - LOCAL_KEEP_VERSIONS))) delete files[old];
      await ext().storage.local.set({ [KEY]: files });
      log.info('stored file in browser storage', { filename, bytes: bytes.length, kept: Object.keys(files).length });
    });
  }

  async remove(filenames) {
    await withLock(async () => {
      const files = await this.#files();
      for (const name of filenames) delete files[name];
      await ext().storage.local.set({ [KEY]: files });
    });
  }
}

export const local = {
  id: 'local',
  name: 'This browser',
  cloud: false,
  connectMethods: [],
  validateConfig: (config) => config,
  describe: () => ({ where: 'this browser profile only', note: 'Export the vault or connect a cloud provider to keep a copy elsewhere.' }),
  openBackend: () => new LocalBackend(),
};
