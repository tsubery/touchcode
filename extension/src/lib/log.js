// Verbose, namespaced logging. Default level is "debug" so execution can be
// traced end to end in the extension's DevTools consoles.
//
// Rules for callers (enforced by review, see README):
//   - never log TOTP secrets, data keys, PRF outputs, recovery codes or tokens;
//   - log lengths, counts, IDs, versions and HTTP statuses instead;
//   - use describeToken() for tokens.

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 };
let currentLevel = 'debug';

export function setLogLevel(level) {
  if (!(level in LEVELS)) {
    console.warn('[touchcode] unknown log level, keeping', currentLevel, 'requested:', level);
    return;
  }
  currentLevel = level;
}

export function getLogLevel() {
  return currentLevel;
}

export function createLogger(namespace) {
  const emit = (level) => (...args) => {
    if (LEVELS[level] < LEVELS[currentLevel]) return;
    const prefix = `[touchcode ${new Date().toISOString()}] [${level.toUpperCase()}] [${namespace}]`;
    const fn = level === 'debug' ? console.debug : level === 'info' ? console.info : level === 'warn' ? console.warn : console.error;
    fn.call(console, prefix, ...args);
  };
  return {
    debug: emit('debug'),
    info: emit('info'),
    warn: emit('warn'),
    error: emit('error'),
    // Times an async step and logs start, end, duration and failure.
    async step(name, fn) {
      const started = performance.now();
      emit('debug')(`→ ${name}`);
      try {
        const result = await fn();
        emit('debug')(`← ${name} ok (${Math.round(performance.now() - started)} ms)`);
        return result;
      } catch (err) {
        emit('warn')(`✗ ${name} failed after ${Math.round(performance.now() - started)} ms:`, err?.name, err?.message);
        throw err;
      }
    },
  };
}

export function describeToken(token) {
  if (typeof token !== 'string') return '<no token>';
  return `<token ${token.length} chars>`;
}
