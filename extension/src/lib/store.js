// Persistent state (storage.local) and the unlocked session (storage.session,
// memory only, cleared when the browser closes or the auto-lock fires).
//
// storage.local holds: the storage provider config (may include a bearer
// token), the latest ENCRYPTED vault envelope (offline cache), and the highest
// version seen per backend and vault (rollback detection). Nothing in
// storage.local is a TOTP secret.
import { assertBytes, assertInt, assertString } from './assert.js';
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

export async function getCache() {
  return getLocal(KEYS.cache);
}

export async function setCache(backendId, envelope, filename) {
  assertString(backendId, 'backendId', { max: 2000 });
  await setLocal(KEYS.cache, { backendId, envelope, filename, vaultId: envelope.vault_id, version: envelope.version, cachedAt: new Date().toISOString() });
  log.debug('cached encrypted envelope', { backendId, filename, version: envelope.version });
}

// Per backend: different backends legitimately hold different histories of
// the same vault (e.g. after an import), but one backend must never go back.
export async function getHighestSeen(backendId, vaultId) {
  const all = (await getLocal(KEYS.highest)) ?? {};
  // Keys without a backend predate providers, when everything was in Homefolder.
  const legacy = backendId.startsWith('homefolder:') ? all[vaultId] ?? 0 : 0;
  return Math.max(all[`${backendId}|${vaultId}`] ?? 0, legacy);
}

// The newest data key generation (epochOf) seen there. Anything written with an
// older key later on is a stale browser or a revoked key at work.
export async function getHighestEpoch(backendId, vaultId) {
  return (await getLocal(KEYS.epochs))?.[`${backendId}|${vaultId}`] ?? 0;
}

async function raise(storageKey, key, value) {
  const all = (await getLocal(storageKey)) ?? {};
  if ((all[key] ?? 0) >= value) return;
  all[key] = value;
  await setLocal(storageKey, all);
  log.debug('highest seen updated', { storageKey, key, value });
}

export async function noteSeen(backendId, vaultId, version, epoch) {
  assertInt(version, 'version', { min: 1 });
  assertInt(epoch, 'epoch', { min: 0 });
  const key = `${backendId}|${vaultId}`;
  await raise(KEYS.highest, key, version);
  await raise(KEYS.epochs, key, epoch);
}

// ---- session -------------------------------------------------------------

async function saveSession(session) {
  await ext().storage.session.set({ [SESSION_KEY]: session });
  try {
    await ext().alarms.create(AUTOLOCK_ALARM, { when: session.unlockedUntil });
  } catch (err) {
    log.warn('could not schedule auto-lock alarm; pages still enforce expiry', err?.message);
  }
}

export async function startSession({ dekRaw, vaultId, slotId }) {
  assertBytes(dekRaw, 'data key', 32);
  const { autoLockMinutes } = await getSettings();
  await saveSession({ dek: toBase64Url(dekRaw), vaultId, slotId, unlockedUntil: Date.now() + autoLockMinutes * 60_000 });
  log.info('vault unlocked', { vaultId, slotId, autoLockMinutes });
}

// Restarts the auto-lock countdown while the vault is being worked on, and
// switches to dekRaw if the vault got a new data key.
// Never revives an expired session. Returns whether it was extended.
export async function touchSession({ dekRaw } = {}) {
  const s = (await ext().storage.session.get(SESSION_KEY))?.[SESSION_KEY];
  if (!s || Date.now() >= s.unlockedUntil) return false;
  const { autoLockMinutes } = await getSettings();
  await saveSession({ ...s, ...(dekRaw && { dek: toBase64Url(dekRaw) }), unlockedUntil: Date.now() + autoLockMinutes * 60_000 });
  log.debug('auto-lock postponed', { autoLockMinutes });
  return true;
}

export async function getSession() {
  const out = await ext().storage.session.get(SESSION_KEY);
  const s = out?.[SESSION_KEY];
  if (!s) return null;
  if (Date.now() >= s.unlockedUntil) {
    log.info('session expired, locking');
    await lock();
    return null;
  }
  return { dekRaw: fromBase64Url(s.dek), vaultId: s.vaultId, slotId: s.slotId, unlockedUntil: s.unlockedUntil };
}

export async function lock() {
  await ext().storage.session.remove(SESSION_KEY);
  try {
    await ext().alarms.clear(AUTOLOCK_ALARM);
  } catch {
    /* alarms unavailable in tests */
  }
  log.info('vault locked');
}
