// Persistent state (storage.local) and the unlocked session (storage.session,
// memory only, cleared when the browser closes or the auto-lock fires).
//
// storage.local holds: the storage provider config (may include a bearer
// token), the latest ENCRYPTED vault envelope (offline cache), and the highest
// version seen per backend and vault (rollback detection). Nothing in
// storage.local is a TOTP secret.
import { assert, assertInt, assertString } from './assert.js';
import { fromBase64Url, toBase64Url } from './bytes.js';
import { ext } from './ext.js';
import { createLogger, setLogLevel } from './log.js';

const log = createLogger('store');
const KEYS = { config: 'tc.config', cache: 'tc.cache', highest: 'tc.highestSeen', epochs: 'tc.highestEpoch', settings: 'tc.settings' };
const SESSION_KEY = 'tc.session';
export const AUTOLOCK_ALARM = 'tc-autolock';
// The auto-lock only covers the settings page: codes always take a touch.
export const DEFAULT_SETTINGS = { autoLockMinutes: 15, logLevel: 'debug' };

async function getLocal(key) {
  const out = await ext().storage.local.get(key);
  return out?.[key] ?? null;
}

async function setLocal(key, value) {
  await ext().storage.local.set({ [key]: value });
}

export async function getSettings() {
  return { ...DEFAULT_SETTINGS, ...(await getLocal(KEYS.settings)) };
}

export async function setSettings(patch) {
  const next = { ...(await getSettings()), ...patch };
  assertInt(next.autoLockMinutes, 'autoLockMinutes', { min: 1, max: 240 });
  await setLocal(KEYS.settings, next);
  setLogLevel(next.logLevel);
  log.info('settings saved', next);
  return next;
}

// Call at the top of every page so the log level applies everywhere.
export async function initLogging() {
  try {
    setLogLevel((await getSettings()).logLevel);
  } catch (err) {
    console.warn('[touchcode] could not load log level', err);
  }
}

// With nothing saved the vault lives in this browser ("local" provider).
export async function getConfig() {
  const config = await getLocal(KEYS.config);
  if (!config) return { provider: 'local' };
  // Saved before providers existed, when Homefolder was the only storage.
  if (!config.provider && config.tenantOrigin) return { ...config, provider: 'homefolder' };
  return config;
}

// Callers validate through the provider first; this only persists.
export async function setConfig(config) {
  assertString(config?.provider, 'config.provider', { max: 40 });
  await setLocal(KEYS.config, config);
  log.info('storage provider saved', { provider: config.provider });
}

// All pages (including the alarm worker) share this lock. Never hold it
// over a network request, user prompt or cryptographic operation.
let pending = Promise.resolve();
function exclusive(fn) {
  if (globalThis.navigator?.locks) return navigator.locks.request('tc.state', fn);
  const result = pending.then(fn);
  pending = result.catch(() => {});
  return result;
}

const GUARD = 'tc.generation';
export async function generation() {
  return (await ext().storage.session.get(GUARD))[GUARD] ?? null;
}

function keyFor(backendId, vaultId) {
  return `${backendId}|${vaultId}`;
}

function highest(all, backendId, vaultId) {
  const legacy = backendId.startsWith('homefolder:') ? all[vaultId] ?? 0 : 0;
  return Math.max(all[keyFor(backendId, vaultId)] ?? 0, legacy);
}

export async function getHighestSeen(backendId, vaultId) {
  return highest((await getLocal(KEYS.highest)) ?? {}, backendId, vaultId);
}

export async function getHighestEpoch(backendId, vaultId) {
  return (await getLocal(KEYS.epochs))?.[keyFor(backendId, vaultId)] ?? 0;
}

export class StaleSnapshotError extends Error {
  constructor() {
    super('A newer vault or key is already known to this browser. Reopen Touchcode to use the latest version.');
    this.name = 'StaleSnapshotError';
  }
}

async function checkSnapshot(backendId, envelope) {
  const versions = (await getLocal(KEYS.highest)) ?? {};
  const epochs = (await getLocal(KEYS.epochs)) ?? {};
  const key = keyFor(backendId, envelope.vault_id);
  const epoch = envelope.rekey?.epoch ?? 0;
  if (envelope.version < highest(versions, backendId, envelope.vault_id) || epoch < (epochs[key] ?? 0)) {
    throw new StaleSnapshotError();
  }
  versions[key] = envelope.version;
  epochs[key] = epoch;
  return { [KEYS.highest]: versions, [KEYS.epochs]: epochs };
}

export function getCache() {
  return exclusive(async () => {
    const cache = await getLocal(KEYS.cache);
    if (cache) await checkSnapshot(cache.backendId, cache.envelope);
    return cache;
  });
}

// Write the verified file and both rollback records together. On quota
// failure retain the counters and retire the stale offline copy.
export function remember(backendId, envelope, filename, { session, unlock, guard, dekRaw, slotId, cachedAt } = {}) {
  return exclusive(async () => {
    if (guard !== undefined) assert(await generation() === guard, 'The lock or storage changed. Unlock again.');
    const counters = await checkSnapshot(backendId, envelope);
    if (session) {
      try {
        await requireCurrent(session);
      } catch (err) {
        // A durable save can finish after a switch. Keep its rollback
        // records without replacing the new provider's offline copy.
        if (dekRaw) {
          const old = await getLocal(KEYS.cache);
          if (old?.backendId === backendId && old.vaultId === envelope.vault_id && old.version < envelope.version) {
            await ext().storage.local.remove(KEYS.cache);
          }
          await ext().storage.local.set(counters);
        }
        throw err;
      }
    }
    const cache = { backendId, envelope, filename, vaultId: envelope.vault_id, version: envelope.version, cachedAt: cachedAt ?? new Date().toISOString() };
    try {
      await ext().storage.local.set({ ...counters, [KEYS.cache]: cache });
    } catch (err) {
      await ext().storage.local.remove(KEYS.cache);
      await ext().storage.local.set(counters);
      throw err;
    }
    if (unlock) {
      const id = crypto.randomUUID();
      await saveSession({ id, backendId, vaultId: envelope.vault_id, slotId: unlock.slotId, dek: toBase64Url(unlock.dekRaw) });
    } else if (session && dekRaw) {
      const s = await requireCurrent(session);
      s.dek = toBase64Url(dekRaw);
      if (slotId) s.slotId = slotId;
      assert(await saveSession(s), 'vault session expired');
    }
  });
}

// ---- session -------------------------------------------------------------

async function saveSession(session) {
  const { autoLockMinutes } = await getSettings();
  if (session.unlockedUntil && Date.now() >= session.unlockedUntil) return false;
  session.unlockedUntil = Date.now() + autoLockMinutes * 60_000;
  await ext().storage.session.set({ [SESSION_KEY]: session, [GUARD]: session.id });
  try {
    await ext().alarms.create(AUTOLOCK_ALARM, { when: session.unlockedUntil });
  } catch (err) {
    log.warn('could not schedule auto-lock alarm; pages still enforce expiry', err?.message);
  }
  return true;
}

async function clearSession() {
  await ext().storage.session.set({ [GUARD]: crypto.randomUUID() });
  await ext().storage.session.remove(SESSION_KEY);
  try {
    await ext().alarms.clear(AUTOLOCK_ALARM);
  } catch {
    // An obsolete alarm checks the current deadline before locking.
  }
}

async function active() {
  const session = (await ext().storage.session.get(SESSION_KEY))[SESSION_KEY];
  if (!session) return null;
  if (!session.id || Date.now() >= session.unlockedUntil) {
    await clearSession();
    return null;
  }
  return session;
}

async function requireCurrent(expected) {
  const s = await active();
  assert(s && s.id === expected.id && s.backendId === expected.backendId && s.vaultId === expected.vaultId &&
    s.dek === toBase64Url(expected.dekRaw), 'vault is locked or the session changed');
  return s;
}

export function checkSession(expected) {
  return exclusive(async () => { await requireCurrent(expected); });
}

export function touchSession(id) {
  return exclusive(async () => {
    const s = await active();
    if (!s || (id !== undefined && id !== s.id)) return false;
    return saveSession(s);
  });
}

export function expireSession() {
  return exclusive(async () => { await active(); });
}

export function getSession(backendId) {
  return exclusive(async () => {
    const s = await active();
    if (!s || (backendId && backendId !== s.backendId)) return null;
    const { dek, ...metadata } = s;
    return { ...metadata, dekRaw: fromBase64Url(dek) };
  });
}

export function lock(id, dekRaw) {
  return exclusive(async () => {
    if (id !== undefined && (await generation()) !== id) return;
    if (dekRaw && (await active())?.dek !== toBase64Url(dekRaw)) return;
    await clearSession();
  });
}

export function switchConfig(config) {
  return exclusive(async () => {
    await clearSession();
    await setConfig(config);
  });
}
