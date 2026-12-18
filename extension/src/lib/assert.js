// Fail-fast assertions. Every assumption the extension relies on is checked
// with these so a broken invariant surfaces immediately, with context, instead
// of turning into a wrong TOTP code or a corrupted vault later.

export class AssertionError extends Error {
  constructor(message, context) {
    super(`Assertion failed: ${message}`);
    this.name = 'AssertionError';
    this.context = context;
  }
}

export function assert(condition, message, context) {
  if (!condition) {
    const err = new AssertionError(message, context);
    // Log here as well: some callers swallow errors to show a friendly message.
    console.error('[touchcode] [ASSERT]', err.message, context ?? '');
    throw err;
  }
}

export function assertBytes(value, name, expectedLength) {
  assert(value instanceof Uint8Array, `${name} must be a Uint8Array`, { type: Object.prototype.toString.call(value) });
  if (expectedLength !== undefined) {
    assert(value.length === expectedLength, `${name} must be ${expectedLength} bytes`, { length: value.length });
  }
}

export function assertString(value, name, { min = 1, max = 1 << 20, pattern } = {}) {
  assert(typeof value === 'string', `${name} must be a string`, { type: typeof value });
  assert(value.length >= min && value.length <= max, `${name} length must be ${min}..${max}`, { length: value.length });
  if (pattern) assert(pattern.test(value), `${name} has an invalid format`, { pattern: String(pattern) });
}

export function assertInt(value, name, { min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER } = {}) {
  assert(Number.isSafeInteger(value), `${name} must be a safe integer`, { value });
  assert(value >= min && value <= max, `${name} must be in ${min}..${max}`, { value });
}

export function assertOneOf(value, name, allowed) {
  assert(allowed.includes(value), `${name} must be one of ${allowed.join(', ')}`, { value });
}
