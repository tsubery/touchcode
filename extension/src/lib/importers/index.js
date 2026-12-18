// Bulk importers for other authenticator apps' export files. To add one,
// write a module like lastpass.js (detect + parse to plain TOTP fields) and
// list it here; the vault page handles review and saving.
import { assert } from '../assert.js';
import { fromUtf8 } from '../bytes.js';
import { lastpass } from './lastpass.js';

export const IMPORTERS = [lastpass];
export const MAX_IMPORT_FILE_BYTES = 4 << 20;

// Returns { importer, items, skipped } for the first importer that recognizes the file.
export function parseAuthenticatorExport(bytes) {
  assert(bytes.length <= MAX_IMPORT_FILE_BYTES, 'That file is too large to be an authenticator export.');
  let json;
  try {
    json = JSON.parse(fromUtf8(bytes));
  } catch {
    assert(false, `That file is not JSON. Supported exports: ${IMPORTERS.map((i) => i.name).join(', ')}.`);
  }
  const importer = IMPORTERS.find((i) => i.detect(json));
  assert(importer, `That file is not a supported export. Supported: ${IMPORTERS.map((i) => i.name).join(', ')}.`);
  return { importer, ...importer.parse(json) };
}
