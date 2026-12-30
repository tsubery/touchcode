// Minimal Homefolder HTTP client for one vault folder.
// Contract: <tenant>/llms.txt and /openapi.json ("Browser extensions" and
// "Generate a public token link" sections).
import { assert, assertBytes, assertString } from '../../lib/assert.js';
import { equalBytes, fromBase64, toBase64Url, randomBytes } from '../../lib/bytes.js';
import { createLogger, describeToken } from '../../lib/log.js';
import { BackendError, BackendOfflineError } from '../errors.js';

const log = createLogger('homefolder');

export const REQUIRED_OPERATIONS = ['list', 'read', 'create'];
export const UNWANTED_OPERATIONS = ['modify', 'manage'];
export const DETAIL_TYPE = 'homefolder_folder';
// Homefolder rejects permission links whose encoded parameters exceed this.
const MAX_LINK_PARAMS_BYTES = 6000;
const FOLDER_RE = /^(?!\/)(?!.*\/\/)(?!.*\/$)[^\\\u0000-\u001f]+$/;
const RESERVED_SEGMENTS = new Set(['.', '..', '_meta', '_folder.json', '_schema.json']);

export class HomefolderError extends BackendError {
  constructor({ status, code, message, requestId, body }) {
    super(message, { status, code, requestId });
    this.name = 'HomefolderError';
    this.body = body;
  }
}

export function validateOrigin(origin) {
  assertString(origin, 'origin', { max: 300 });
  let u;
  try {
    u = new URL(origin);
  } catch {
    assert(false, 'origin is not a URL', { origin });
  }
  assert(u.origin === origin, 'origin must be scheme://host[:port] with no path or trailing slash', { origin });
  const loopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]';
  assert(u.protocol === 'https:' || (u.protocol === 'http:' && loopback), 'origin must be https (or http on loopback)', { origin });
  return origin;
}

export function validateFolder(folder) {
  assertString(folder, 'folder', { max: 1024, pattern: FOLDER_RE });
  for (const seg of folder.split('/')) {
    assert(seg.length > 0 && !RESERVED_SEGMENTS.has(seg), 'folder contains an empty or reserved segment', { folder });
  }
  return folder;
}

export function encodeFolderPath(folder) {
  return validateFolder(folder).split('/').map(encodeURIComponent).join('/');
}

// Builds the public token link: `name` and `authorization_details` (RFC 9396),
// plus `origins`, `redirect_uri` and `state` for the extension hand-off.
// `origins` is not a protection (anything but a browser can send any Origin),
// but Homefolder refuses an extension's redirect_uri without it, and answers
// CORS only for origins listed on a token.
export function buildPermissionRequestUrl({ baseOrigin, name, folder, origin, redirectUri, state }) {
  validateOrigin(baseOrigin);
  validateFolder(folder);
  assertString(name, 'token name', { max: 120, pattern: /^[A-Za-z0-9 .,:;_/()[\]@#&+'-]+$/ });
  const details = [{ type: DETAIL_TYPE, folder, actions: [...REQUIRED_OPERATIONS] }];
  const params = new URLSearchParams({ name, authorization_details: JSON.stringify(details) });
  if (origin) params.set('origins', JSON.stringify([origin]));
  if (redirectUri) {
    assert(origin, 'redirect_uri needs the extension origin in origins');
    assertString(state, 'state', { min: 16, max: 128, pattern: /^[A-Za-z0-9_-]+$/ });
    params.set('redirect_uri', redirectUri);
    params.set('state', state);
  }
  const query = params.toString();
  assert(query.length <= MAX_LINK_PARAMS_BYTES, 'permission request too long', { length: query.length });
  log.debug('built permission link', { name, folder, origin, redirectUri, queryLength: query.length });
  return `${baseOrigin}/dashboard/permissions/request?${query}`;
}

export function newState() {
  return toBase64Url(randomBytes(24));
}

// Parses "#token=...&tenant_origin=...&state=..." from the identity redirect.
export function parseRedirectResult(redirectedTo, expectedState) {
  assertString(redirectedTo, 'redirect URL', { max: 16384 });
  const hash = new URL(redirectedTo).hash.replace(/^#/, '');
  const params = new URLSearchParams(hash);
  const state = params.get('state');
  assert(state === expectedState, 'state mismatch: this response was not for the request we started');
  const error = params.get('error');
  if (error) throw new HomefolderError({ status: 0, code: error, message: error === 'access_denied' ? 'You declined the request on Homefolder.' : `Homefolder returned an error: ${error}` });
  const token = params.get('token');
  assertString(token, 'token', { min: 8, max: 4096 });
  const tenantOrigin = validateOrigin(params.get('tenant_origin') ?? '');
  const expiresAt = params.get('expires_at') || null;
  log.info('received token from redirect', { token: describeToken(token), tenantOrigin, expiresAt, name: params.get('name') });
  return { token, tenantOrigin, expiresAt, name: params.get('name') ?? '' };
}

export class HomefolderClient {
  constructor({ tenantOrigin, token, fetchImpl }) {
    this.tenantOrigin = validateOrigin(tenantOrigin);
    assertString(token, 'token', { min: 8, max: 4096 });
    this.token = token;
    this.fetch = fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async #request(method, path, { headers = {}, body, expect = [200] } = {}) {
    const url = `${this.tenantOrigin}${path}`;
    const started = performance.now();
    log.debug(`${method} ${path}`, { headers: Object.keys(headers), bodyBytes: body?.length ?? body?.byteLength ?? 0 });
    let res;
    try {
      res = await this.fetch(url, { method, headers: { Authorization: `Bearer ${this.token}`, ...headers }, body, cache: 'no-store', credentials: 'omit' });
    } catch (err) {
      // A response without CORS headers also lands here: the browser hides it.
      log.warn('network error', { method, path, error: err?.message });
      throw new BackendOfflineError(`Could not reach ${this.tenantOrigin}. Either you are offline, or the token does not list this extension's origin (${globalThis.location?.origin ?? 'unknown'}): connect again, or add it on Homefolder's Tokens tab.`);
    }
    const requestId = res.headers.get('x-request-id');
    const text = await res.text();
    let json = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    log.debug(`${method} ${path} → ${res.status}`, { ms: Math.round(performance.now() - started), requestId, bytes: text.length });
    if (!expect.includes(res.status)) {
      const code = json?.error ?? json?.title ?? `http_${res.status}`;
      const retryAfter = res.headers.get('retry-after');
      throw new HomefolderError({
        status: res.status,
        code,
        requestId,
        body: json,
        message: `Homefolder ${method} ${path} failed: ${res.status} ${code}${requestId ? ` (request ${requestId})` : ''}${retryAfter ? `, retry after ${retryAfter}s` : ''}`,
      });
    }
    return { status: res.status, json, headers: res.headers };
  }

  async operation(name, args) {
    assertString(name, 'operation', { max: 64, pattern: /^[a-z_]+$/ });
    const { json } = await this.#request('POST', `/v1/operations/${name}`, {
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(args ?? {}),
    });
    assert(json && typeof json === 'object', `operation ${name} returned no JSON object`);
    return json;
  }

  async inspectToken(folder) {
    const result = await this.operation('inspect_token', folder ? { folder } : {});
    log.info('inspect_token', { name: result.name, expires_at: result.expires_at, permissions: result.permissions });
    return result;
  }

  // Returns every filename in the folder, following pagination.
  async listFilenames(folder) {
    validateFolder(folder);
    const names = [];
    const seen = new Set();
    let cursor;
    for (let page = 0; page < 100; page++) {
      const result = await this.operation('list_documents', cursor ? { folder, cursor } : { folder });
      const items = result.documents ?? result.files ?? result.items ?? result.filenames;
      assert(Array.isArray(items), 'list_documents returned an unexpected shape', { keys: Object.keys(result) });
      for (const item of items) {
        const name = typeof item === 'string' ? item : item?.filename ?? item?.name;
        assert(typeof name === 'string', 'list_documents item without a filename', { itemKeys: item && Object.keys(item) });
        names.push(name);
      }
      cursor = result.next_cursor;
      if (cursor == null || cursor === '') {
        assert(!result.has_more, 'list_documents returned an incomplete listing without a cursor');
        return names;
      }
      assert(typeof cursor === 'string' && !seen.has(cursor), 'list_documents returned an invalid or repeated cursor');
      seen.add(cursor);
    }
    throw new BackendError('The folder listing is incomplete after 100 pages. Refusing to use a partial vault history.');
  }

  // Reads an opaque document. Returns raw bytes, or the parsed object if the
  // server chose to treat it as JSON (the vault format accepts both).
  async readDocument(folder, filename) {
    validateFolder(folder);
    assertString(filename, 'filename', { max: 255 });
    const result = await this.operation('read_document', { folder, filename });
    let content = result.content;
    if (result.encoding === 'base64') {
      assert(typeof content === 'string', 'base64 content must be a string');
      content = fromBase64(content);
    }
    log.debug('read document', { folder, filename, revision: result.revision, encoding: result.encoding ?? 'json' });
    return { content, revision: result.revision };
  }

  // Creates `filename` with exactly these bytes, immutable (Final).
  // Returns 'created' | 'duplicate' | 'accepted'. Throws HomefolderError 409 on conflict.
  async createFinal(folder, filename, bytes) {
    assertBytes(bytes, 'document bytes');
    assertString(filename, 'filename', { max: 255, pattern: /^[A-Za-z0-9._-]+$/ });
    const { status, json } = await this.#request('POST', `/v1/folders/${encodeFolderPath(folder)}`, {
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${filename}"`,
        Prefer: 'exact-filename',
        Final: 'true',
      },
      body: bytes,
      expect: [200, 201],
    });
    const result = json?.status;
    assert(['created', 'duplicate', 'accepted'].includes(result), 'unexpected create result', { status, result });
    if (result !== 'accepted' || json.path != null) {
      const path = json.path;
      assert(path === `${folder}/${filename}`, 'server stored the document under a different name', { path, filename });
    }
    if (result === 'accepted') {
      const { content } = await this.readDocument(folder, filename);
      assert(content instanceof Uint8Array && equalBytes(content, bytes), 'Could not verify the saved vault at its exact destination.');
    }
    log.info('created document', { folder, filename, result, bytes: bytes.length });
    return result;
  }
}
