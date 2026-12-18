// Errors every storage backend reports with, so the vault service can react
// (fall back to the cache, retry a save) without knowing which provider it uses.

export class BackendError extends Error {
  constructor(message, { status, code, requestId } = {}) {
    super(message);
    this.name = 'BackendError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

// Unreachable: offline, or the provider rejected this extension before answering.
export class BackendOfflineError extends BackendError {
  constructor(message) {
    super(message, { code: 'offline' });
    this.name = 'BackendOfflineError';
  }
}

// createFinal() found a different file under that name: another device saved first.
export class BackendConflictError extends BackendError {
  constructor(filename) {
    super(`${filename} already exists with different content`, { code: 'conflict', status: 409 });
    this.name = 'BackendConflictError';
    this.filename = filename;
  }
}
