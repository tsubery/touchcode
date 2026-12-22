// In-memory Homefolder tenant implementing the parts of the real contract the
// extension uses, including the parts that break the extension when ignored:
// which permission links are refused, and which origins get CORS (see "Browser
// apps" and "Browser extensions" in https://homefolder.ai/llms.txt). Used by
// unit tests (as a fetch implementation) and by the E2E test (as a real HTTP
// server).
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';

const ALLOW_HEADERS = 'authorization, content-type, content-disposition, content-encoding, prefer, final, if-match, if-none-match, source-id';

export class FakeHomefolder {
  constructor({ tenantOrigin = 'https://me.homefolder.test', verbose = false } = {}) {
    this.tenantOrigin = tenantOrigin;
    this.tokens = new Map(); // token -> { name, grants: [{folder, operations}], origins: [] }
    this.files = new Map(); // `${folder}/${filename}` -> { bytes, final }
    this.log = [];
    this.verbose = verbose;
    this.hooks = {};
  }

  addToken(token, { name = 'test', folder, operations, origins = [] }) {
    this.tokens.set(token, { name, grants: [{ folder, scope: 'exact', operations }], origins });
  }

  // GET /dashboard/permissions/request, approved at once by the owner.
  approve(params) {
    const refuse = (message) => ({ status: 400, headers: { 'content-type': 'text/plain' }, body: message });
    const origins = JSON.parse(params.get('origins') ?? '[]');
    const redirect = params.get('redirect_uri');
    const extensionId = /^https:\/\/([a-p]{32})\.chromiumapp\.org\/$/.exec(redirect)?.[1];
    const listed = extensionId ? origins.includes(`chrome-extension://${extensionId}`) : origins.some((o) => o.startsWith('moz-extension://'));
    if (redirect && !listed) return refuse('redirect_uri belongs to an extension that origins does not list. Add its chrome-extension:// or moz-extension:// origin.');
    if (redirect && !/^[A-Za-z0-9_-]{16,128}$/.test(params.get('state') ?? '')) return refuse('state');
    const [detail] = JSON.parse(params.get('authorization_details'));
    const token = `tok-approved-${this.tokens.size}`;
    this.addToken(token, { name: params.get('name'), folder: detail.folder, operations: detail.actions, origins });
    this.record({ path: '/dashboard/permissions/request', result: 'approved' });
    if (!redirect) return { status: 200, headers: { 'content-type': 'text/plain' }, body: token };
    const reply = new URLSearchParams({ token, tenant_origin: this.tenantOrigin, state: params.get('state'), expires_at: '' });
    return { status: 302, headers: { location: `${redirect}#${reply}` }, body: '' };
  }

  record(entry) {
    this.log.push(entry);
    if (this.verbose) console.log('[fake-homefolder]', JSON.stringify(entry));
  }

  // Core handler: (method, path, headers(lowercase), body Uint8Array) -> {status, headers, body}
  async handle(method, path, headers, body) {
    const origin = headers.origin;
    const cors = (o) => (o ? { 'access-control-allow-origin': o, vary: 'Origin', 'access-control-expose-headers': 'etag, preference-applied, retry-after, x-request-id' } : {});
    const json = (status, obj, extra = {}) => ({ status, headers: { 'content-type': 'application/json', ...extra }, body: JSON.stringify(obj) });
    if (method === 'GET' && path.startsWith('/dashboard/permissions/request?')) return this.approve(new URL(path, this.tenantOrigin).searchParams);
    const foreign = origin && origin !== this.tenantOrigin;
    if (foreign && ![...this.tokens.values()].some((t) => t.origins.includes(origin))) {
      this.record({ method, path, origin, result: 'invalid_origin' });
      return json(403, { error: 'invalid_origin' });
    }
    const extra = cors(origin);

    if (method === 'OPTIONS') {
      this.record({ method, path, origin, result: 'preflight_ok' });
      return { status: 204, headers: { ...extra, 'access-control-allow-methods': 'GET, POST, PUT, OPTIONS', 'access-control-allow-headers': ALLOW_HEADERS, 'access-control-max-age': '600' }, body: '' };
    }

    const auth = /^Bearer (.+)$/.exec(headers.authorization ?? '');
    const token = auth ? this.tokens.get(auth[1]) : null;
    if (!token) {
      this.record({ method, path, origin, result: 'unauthorized' });
      return json(401, { status: 401, type: 'about:blank', title: 'Unauthorized' }, extra);
    }
    if (foreign && !token.origins.includes(origin)) {
      this.record({ method, path, origin, result: 'origin_not_bound' });
      return json(403, { error: 'origin_not_bound' }, extra);
    }
    const can = (folder, op) => token.grants.some((g) => g.folder === folder && g.operations.includes(op));
    const fail = (status, error) => {
      this.record({ method, path, result: error });
      return json(status, { error }, extra);
    };

    let m;
    if (method === 'POST' && (m = /^\/v1\/operations\/([a-z_]+)$/.exec(path))) {
      const args = JSON.parse(new TextDecoder().decode(body) || '{}');
      const op = m[1];
      this.record({ method, path, op, folder: args.folder, filename: args.filename });
      if (op === 'inspect_token') {
        const out = { name: token.name, expires_at: null, namespace: 'raw', grants: token.grants, origins: token.origins };
        if (args.folder) Object.assign(out, { folder: args.folder, permissions: token.grants.filter((g) => g.folder === args.folder).flatMap((g) => g.operations) });
        return json(200, out, extra);
      }
      if (op === 'list_documents') {
        if (!can(args.folder, 'list')) return fail(403, 'forbidden');
        const prefix = `${args.folder}/`;
        const documents = [...this.files.keys()].filter((k) => k.startsWith(prefix)).map((k) => ({ filename: k.slice(prefix.length) })).sort((a, b) => a.filename.localeCompare(b.filename));
        return json(200, { documents, next_cursor: null }, extra);
      }
      if (op === 'read_document') {
        if (!can(args.folder, 'read')) return fail(403, 'forbidden');
        const f = this.files.get(`${args.folder}/${args.filename}`);
        if (!f) return fail(404, 'not_found');
        return json(200, { content: Buffer.from(f.bytes).toString('base64'), encoding: 'base64', revision: revision(f.bytes) }, extra);
      }
      return fail(404, 'not_found');
    }

    if (method === 'POST' && (m = /^\/v1\/folders\/(.+)$/.exec(path))) {
      const folder = m[1].split('/').map(decodeURIComponent).join('/');
      if (!can(folder, 'create')) return fail(403, 'forbidden');
      const filename = /filename="([^"]+)"/.exec(headers['content-disposition'] ?? '')?.[1];
      if (!filename || headers.prefer !== 'exact-filename') return fail(400, 'invalid_arguments');
      const key = `${folder}/${filename}`;
      if (this.hooks.beforeCreate) await this.hooks.beforeCreate({ folder, filename });
      const existing = this.files.get(key);
      if (existing) {
        if (Buffer.compare(Buffer.from(existing.bytes), Buffer.from(body)) === 0) {
          this.record({ method, path, filename, result: 'duplicate' });
          return json(200, { status: 'duplicate', folder, path: key }, extra);
        }
        this.record({ method, path, filename, result: 'name_conflict' });
        return json(409, { error: 'name_conflict' }, extra);
      }
      this.files.set(key, { bytes: new Uint8Array(body), final: headers.final === 'true' });
      this.record({ method, path, filename, result: 'created', bytes: body.length });
      return json(201, { status: 'created', folder, path: key }, extra);
    }
    return fail(404, 'not_found');
  }

  // fetch-compatible function for unit tests. `origin` simulates the browser's Origin header.
  fetchAs(origin) {
    return async (url, init = {}) => {
      if (this.offline) throw new TypeError('Failed to fetch');
      const u = new URL(url);
      const headers = Object.fromEntries(Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
      if (origin) headers.origin = origin;
      const body = init.body === undefined ? new Uint8Array() : typeof init.body === 'string' ? new TextEncoder().encode(init.body) : new Uint8Array(init.body);
      const res = await this.handle(init.method ?? 'GET', u.pathname, headers, body);
      return new Response(res.status === 204 ? null : res.body, { status: res.status, headers: res.headers });
    };
  }

  // Real HTTP server for E2E tests.
  listen(port = 0) {
    const server = createServer(async (req, res) => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const headers = Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : v]));
      try {
        const url = new URL(req.url, 'http://x');
        const path = url.pathname.startsWith('/dashboard/') ? url.pathname + url.search : url.pathname;
        const out = await this.handle(req.method, path, headers, new Uint8Array(Buffer.concat(chunks)));
        res.writeHead(out.status, { 'x-request-id': `fake-${this.log.length}`, ...out.headers });
        res.end(out.body);
      } catch (err) {
        console.error('[fake-homefolder] handler error', err);
        res.writeHead(500);
        res.end();
      }
    });
    return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
  }
}

function revision(bytes) {
  return `"sha256:${createHash('sha256').update(bytes).digest('hex')}"`;
}

// Minimal storage.local / storage.session / alarms for unit tests.
export function fakeExt() {
  const area = () => {
    const data = new Map();
    return {
      data,
      async get(key) {
        return data.has(key) ? { [key]: structuredClone(data.get(key)) } : {};
      },
      async set(obj) {
        for (const [k, v] of Object.entries(obj)) data.set(k, structuredClone(v));
      },
      async remove(keys) {
        for (const k of [keys].flat()) data.delete(k);
      },
    };
  };
  return { storage: { local: area(), session: area() }, alarms: { async create() {}, async clear() {} } };
}
