// Homefolder as a vault storage provider. Each vault version is an immutable
// (Final) document in one folder; the token needs only list, read and create
// there.
import { assert, assertString } from '../../lib/assert.js';
import { createLogger } from '../../lib/log.js';
import { BackendConflictError } from '../errors.js';
import {
  HomefolderClient,
  HomefolderError,
  REQUIRED_OPERATIONS,
  UNWANTED_OPERATIONS,
  buildPermissionRequestUrl,
  newState,
  parseRedirectResult,
  validateFolder,
  validateOrigin,
} from './client.js';

const log = createLogger('homefolder-provider');
const DEFAULT_BASE = 'https://homefolder.ai';
const DEFAULT_FOLDER = 'secrets/totp';

class HomefolderBackend {
  constructor(config, { fetchImpl } = {}) {
    this.client = new HomefolderClient({ tenantOrigin: config.tenantOrigin, token: config.token, fetchImpl });
    this.folder = validateFolder(config.folder);
    this.id = `homefolder:${config.tenantOrigin}/${config.folder}`;
    this.name = 'Homefolder';
  }

  list() {
    return this.client.listFilenames(this.folder);
  }

  async read(filename) {
    return (await this.client.readDocument(this.folder, filename)).content;
  }

  async createFinal(filename, bytes) {
    try {
      await this.client.createFinal(this.folder, filename, bytes);
    } catch (err) {
      if (err instanceof HomefolderError && err.status === 409) throw new BackendConflictError(filename);
      throw err;
    }
  }
}

function cleanOrigin(value) {
  return validateOrigin(String(value ?? '').trim().replace(/\/+$/, ''));
}

async function check(config, env) {
  const client = new HomefolderClient({ tenantOrigin: config.tenantOrigin, token: config.token, fetchImpl: env.fetchImpl });
  const info = await client.inspectToken(config.folder);
  const perms = info.permissions ?? [];
  const missing = REQUIRED_OPERATIONS.filter((p) => !perms.includes(p));
  assert(missing.length === 0, `The token is missing permissions on ${config.folder}: ${missing.join(', ')}`);
  const extra = UNWANTED_OPERATIONS.filter((p) => perms.includes(p));
  if (extra.length) {
    return { level: 'warn', message: `Connected. The token has more permissions than needed (${extra.join(', ')}); consider narrowing it to ${REQUIRED_OPERATIONS.join(', ')}.` };
  }
  return { level: 'ok', message: 'Connected. Token permissions look right.' };
}

export const homefolder = {
  id: 'homefolder',
  name: 'Homefolder',
  cloud: true,
  connectMethods: [
    {
      id: 'approve',
      label: 'Connect to Homefolder',
      help: `Opens Homefolder to approve ${REQUIRED_OPERATIONS.join(', ')} on one folder.`,
      fields: [
        { name: 'baseOrigin', label: 'Homefolder base URL', value: DEFAULT_BASE },
        { name: 'folder', label: 'Vault folder', value: DEFAULT_FOLDER },
      ],
      async run(values, env) {
        const baseOrigin = cleanOrigin(values.baseOrigin);
        const folder = validateFolder(values.folder.trim());
        const state = newState();
        const redirectUri = env.redirectUri();
        const url = buildPermissionRequestUrl({ baseOrigin, name: env.clientName, folder, origin: env.origin, redirectUri, state });
        log.info('starting permission flow', { baseOrigin, folder, redirectUri });
        let redirected;
        try {
          redirected = await env.launchWebAuthFlow(url);
        } catch (err) {
          throw new Error(`Homefolder approval did not complete (${err.message}). If Homefolder showed the token instead of returning it, use "Generate token manually".`);
        }
        const result = parseRedirectResult(redirected, state);
        return { provider: 'homefolder', baseOrigin, tenantOrigin: result.tenantOrigin, folder, token: result.token, tokenName: result.name, expiresAt: result.expiresAt };
      },
    },
    {
      id: 'manual',
      label: 'Save token',
      collapsed: 'Generate token manually',
      help: [
        `Press Open Homefolder. It asks for a token that can ${REQUIRED_OPERATIONS.join(', ')} in the vault folder below, for this extension's origin: ${globalThis.location?.origin}`,
        'Choose how long the token lasts, and approve it. Leave the origin in place: without it, Homefolder does not answer this extension.',
        'Copy the token and the tenant URL that Homefolder shows into the fields below, and press Save token.',
      ],
      // Without redirect_uri, Homefolder shows the token after approval.
      open: {
        label: 'Open Homefolder',
        url: (values, env) =>
          buildPermissionRequestUrl({ baseOrigin: values.tenantOrigin.trim() ? cleanOrigin(values.tenantOrigin) : DEFAULT_BASE, name: env.clientName, folder: validateFolder(values.folder.trim()), origin: env.origin }),
      },
      fields: [
        { name: 'tenantOrigin', label: 'Tenant URL', placeholder: 'https://me.homefolder.ai' },
        { name: 'folder', label: 'Vault folder', value: DEFAULT_FOLDER },
        { name: 'token', label: 'Token', secret: true },
      ],
      async run(values, env) {
        const token = values.token.trim();
        assert(token.length >= 8, 'Paste the token first.');
        const config = { provider: 'homefolder', tenantOrigin: cleanOrigin(values.tenantOrigin), folder: validateFolder(values.folder.trim()), token, tokenName: 'manual', expiresAt: null };
        await check(config, env); // only save a token that works
        return config;
      },
    },
  ],

  validateConfig(config) {
    validateOrigin(config.tenantOrigin);
    validateFolder(config.folder);
    assertString(config.token, 'token', { min: 8, max: 4096 });
    return config;
  },

  describe(config) {
    return {
      where: `${config.tenantOrigin}, folder ${config.folder}`,
      note: `Token “${config.tokenName || 'unnamed'}”, ${config.expiresAt ? `expires ${config.expiresAt}` : 'no expiry'}.`,
    };
  },

  openBackend(config, options) {
    return new HomefolderBackend(config, options);
  },

  check,
};
