// In-memory Homefolder tenant implementing the parts of the real contract the
// extension uses, including the origin rules for /v1 (token-bound origins and
// CORS, see "Browser apps" in Homefolder's llms.txt). Used by unit tests (as a
// fetch implementation) and by the E2E test (as a real HTTP server).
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

  originSet() {
    return new Set([...this.tokens.values()].flatMap((t) => t.origins));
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
    const foreign = origin && origin !== this.tenantOrigin;
    const known = foreign && this.originSet().has(origin);

    if (method === 'OPTIONS') {
      if (known) {
        this.record({ method, path, origin, result: 'preflight_ok' });
        return { status: 204, headers: { ...cors(origin), 'access-control-allow-methods': 'GET, POST, PUT, OPTIONS', 'access-control-allow-headers': ALLOW_HEADERS, 'access-control-max-age': '600' }, body: '' };
      }
      this.record({ method, path, origin, result: 'invalid_origin' });
      return json(403, { status: 403, type: 'about:blank', title: 'Forbidden' });
    }

    const auth = /^Bearer (.+)$/.exec(headers.authorization ?? '');
    const token = auth ? this.tokens.get(auth[1]) : null;
    if (foreign) {
      if (!token) {
        this.record({ method, path, origin, result: known ? 'unauthorized' : 'invalid_origin' });
        return known ? json(401, { status: 401, type: 'about:blank', title: 'Unauthorized' }, cors(origin)) : json(403, { status: 403, type: 'about:blank', title: 'Forbidden' });
      }
      if (!token.origins.includes(origin)) {
        this.record({ method, path, origin, result: 'origin_not_bound' });
        return json(403, { error: 'origin_not_bound' }, known ? cors(origin) : {});
      }
    } else if (!token) {
      return json(401, { status: 401, type: 'about:blank', title: 'Unauthorized' });
    }
    const extra = foreign ? cors(origin) : {};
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
        const out = await this.handle(req.method, new URL(req.url, 'http://x').pathname, headers, new Uint8Array(Buffer.concat(chunks)));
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
