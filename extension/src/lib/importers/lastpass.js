// LastPass Authenticator "Export accounts" file: plaintext JSON with every
// TOTP secret. Field names follow Bitwarden Authenticator's importer
// (bitwarden/android, authenticator/.../imports/model/LastPassJsonExport.kt).
import { assert } from '../assert.js';

const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];

function text(value) {
  return typeof value === 'string' ? value.trim() : '';
}

export const lastpass = {
  id: 'lastpass',
  name: 'LastPass Authenticator',
  help: 'Export your accounts to a file in LastPass Authenticator. That file is not encrypted: delete it once the import is done.',

  detect(json) {
    const accounts = json?.accounts;
    return Array.isArray(accounts) && accounts.every((a) => a && typeof a === 'object' && 'secret' in a && ('issuerName' in a || 'originalIssuerName' in a));
  },

  // Returns { items: [{ sourceId, issuer, account, secret, algorithm, digits, period }], skipped: [{ name, reason }] }.
  parse(json) {
    assert(this.detect(json), 'This is not a LastPass Authenticator export file.');
    const items = [];
    const skipped = [];
    for (const a of json.accounts) {
      // The edited names are what the person sees in the app; the originals came from the QR code.
      const issuer = text(a.issuerName) || text(a.originalIssuerName);
      const account = text(a.userName) || text(a.originalUserName);
      const name = issuer || account || text(a.accountID) || 'unnamed account';
      const secret = text(a.secret).replace(/[\s-]/g, '').toUpperCase();
      const algorithm = text(a.algorithm).toUpperCase().replace('-', '') || 'SHA1';
      if (!secret) {
        skipped.push({ name, reason: a.pushNotification ? 'LastPass push-notification account with no code' : 'no secret' });
      } else if (!ALGORITHMS.includes(algorithm)) {
        skipped.push({ name, reason: `unsupported algorithm ${algorithm}` });
      } else {
        items.push({ sourceId: text(a.accountID), issuer, account, secret, algorithm, digits: a.digits ?? 6, period: a.timeStep ?? 30 });
      }
    }
    return { items, skipped };
  },
};
