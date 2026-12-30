import { ext, browserLabel } from './lib/ext.js';
import { createLogger } from './lib/log.js';
import * as store from './lib/store.js';
import { loadContext, saveStorage } from './lib/context.js';
import { $, el, show, setStatus, busy, renderCodeList } from './lib/ui.js';
import { cloudProviders, getProvider } from './providers/index.js';
import { ForeignVaultError, NoVaultError, parseVaultFile, validateKeyName } from './lib/vault-service.js';
import { filenameForVersion, newRecoveryCode, parseEnvelope } from './lib/vault-format.js';
import { SHARED_RP_ID, enrollSecurityKey, hasKeyAccess, localRpIds, ownRpId, explainWebauthnError, requestKeyAccess } from './lib/webauthn.js';
import { displayName, newEntry, normalizeSecret, parseOtpauthUri } from './lib/otpauth.js';
import { normalizeDomain, suggestDomain } from './lib/domain.js';
import { assert } from './lib/assert.js';
import { toBase64Url } from './lib/bytes.js';
import { parseSshPublicKey, sshFingerprint } from './lib/ssh.js';
import { IMPORTERS, parseAuthenticatorExport } from './lib/importers/index.js';
import { decodeQr, decodeQrFile, pixelsOf } from './lib/qr.js';

const log = createLogger('vault-page');
const status = $('#status');
let ctx = null;
let loaded = null; // { envelope, filename, source } for the locked view
let stopCodes = () => {};
let allShown = false;

// Wraps WebAuthn DOMExceptions in readable messages.
async function withKey(fn) {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof DOMException) throw new Error(explainWebauthnError(err));
    throw err;
  }
}

// What a provider's connect methods and check() may use from this page.
function providerEnv() {
  return {
    origin: location.origin,
    clientName: `Touchcode (${browserLabel()})`,
    redirectUri: () => ext().identity.getRedirectURL(),
    launchWebAuthFlow: (url) => ext().identity.launchWebAuthFlow({ url, interactive: true }),
  };
}

function download(filename, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  try {
    el('a', { href: url, download: filename }).click();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
}

function slugify(text) {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'key';
}

function fingerprintOf(slot) {
  return sshFingerprint(parseSshPublicKey(slot.ssh_key).wire);
}

// ---------------------------------------------------------------- storage

function renderStorage() {
  const { provider, config } = ctx;
  const { where, note } = provider.describe(config);
  $('#storage-name').textContent = provider.name;
  $('#storage-where').textContent = where;
  $('#storage-note').textContent = note ?? '';
  show($('#storage-test'), typeof provider.check === 'function');
  show($('#storage-disconnect'), provider.cloud);
  $('#storage-disconnect').textContent = `Stop using ${provider.name}`;
  show($('#storage-connect'), !provider.cloud);
  $('#storage-summary').textContent = provider.cloud ? `on, using ${provider.name}` : 'off, the vault is kept in this browser only';
}

// Each provider declares its ways to connect; each becomes a small form.
function renderProviderForms() {
  const box = $('#providers');
  box.replaceChildren();
  for (const provider of cloudProviders()) {
    const card = el('div', { class: 'provider', dataset: { provider: provider.id } }, el('h3', {}, provider.name));
    for (const method of provider.connectMethods) {
      const inputs = {};
      const labels = method.fields.map((field) => {
        inputs[field.name] = el('input', {
          id: `${provider.id}-${method.id}-${field.name}`,
          value: field.value,
          placeholder: field.placeholder,
          type: field.secret ? 'password' : 'text',
          autocomplete: 'off',
          spellcheck: 'false',
        });
        return el('label', {}, el('span', {}, field.label), inputs[field.name]);
      });
      const button = el('button', { id: `${provider.id}-${method.id}-submit`, class: method.collapsed ? null : 'primary' }, method.label);
      button.addEventListener('click', (e) => busy(e.currentTarget, status, () => connect(provider, method, inputs)));
      const help = Array.isArray(method.help) ? el('ol', { class: 'small muted' }, method.help.map((step) => el('li', {}, step))) : method.help && el('p', { class: 'small muted' }, method.help);
      const open = method.open && el('button', { id: `${provider.id}-${method.id}-open`, style: 'margin-bottom:10px', onclick: (e) => busy(e.currentTarget, status, () => ext().tabs.create({ url: method.open.url(formValues(inputs), providerEnv()) })) }, method.open.label);
      const body = [help, open, el('div', { class: 'grid2' }, labels), button];
      card.append(method.collapsed ? el('details', {}, el('summary', {}, method.collapsed), ...body) : el('div', {}, ...body));
    }
    box.append(card);
  }
}

function formValues(inputs) {
  return Object.fromEntries(Object.entries(inputs).map(([name, input]) => [name, input.value]));
}

async function connect(provider, method, inputs) {
  const values = formValues(inputs);
  log.info('connecting provider', { provider: provider.id, method: method.id });
  const config = await method.run(values, providerEnv());
  for (const field of method.fields) if (field.secret) inputs[field.name].value = '';
  await switchStorage(config);
}

// While set, storage events come from this page's own switch, which renders
// once at the end; re-rendering in between would show half-switched state.
let switching = false;

// Moves to another storage and offers to take the vault along: the cache
// holds the newest version this browser verified in the storage it leaves.
async function switchStorage(config) {
  if (switching) return;
  switching = true;
  clearUnlocked();
  try {
    await store.lock();
    const provider = getProvider(config.provider);
    const result = await provider.check?.(config, providerEnv());
    await moveTo(config, result);
  } finally {
    switching = false;
    await refreshAll();
  }
}

async function moveTo(config, check) {
  const previous = await store.getCache();
  await saveStorage(config);
  ctx = await loadContext();
  const notes = [check?.message ?? `Now using ${ctx.provider.name}.`];
  let level = check?.level ?? 'ok';
  if (previous?.envelope && previous.backendId !== ctx.backend.id) {
    const envelope = parseEnvelope(previous.envelope);
    const target = ctx.provider.cloud ? `to ${ctx.provider.name}` : 'into this browser';
    if (confirm(`Copy the vault (version ${envelope.version}) ${target}? It stays encrypted.`)) {
      try {
        const result = await ctx.vault.importEnvelope(envelope);
        notes.push(`Copied vault version ${result.version}. Unlock it to continue.`);
      } catch (err) {
        log.warn('vault not copied', err.message);
        notes.push(`The vault was not copied: ${err.message}`);
        level = 'warn';
      }
    }
  }
  setStatus(status, notes.join(' '), level);
}

async function stopUsingProvider() {
  const { name } = ctx.provider;
  if (!confirm(`Stop using ${name}? Its credentials are removed from this browser; the vault stays in ${name}. You can keep a copy in this browser next.`)) return;
  await switchStorage({ provider: 'local' });
}

// ---------------------------------------------------------------- vault

// A key made usable in other browsers has two slots with the same name.
function keyNames(slots) {
  return [...new Set(slots.map((s) => s.label))].map((l) => `“${l}”`).join(', ');
}

let view = 0;
let deadline = 0;
let expiryTimer;
let sessionId = null;
let scan = 0;
let bulkRead = 0;

function clearUnlocked() {
  view++;
  clearTimeout(expiryTimer);
  sessionId = null;
  deadline = 0;
  stopCodes();
  stopCodes = () => {};
  $('#codes').replaceChildren();
  $('#slots').replaceChildren();
  show($('#v-unlocked'), false);
  show($('#vault-actions'), false);
  $('#v-meta').textContent = '';
  $('#new-recovery-code').textContent = '';
  show($('#new-recovery-box'), false);
  $('#unlock-code').value = '';
  $('#domains-dialog').close();
  $('#domains-rows').replaceChildren();
  $('#domains-title').textContent = '';
  editedEntry = null;
  closeAdd();
  closeBulk();
  setUnfinishedKey(null);
  clearCreation();
  allShown = false;
}

function setDeadline(session) {
  clearTimeout(expiryTimer);
  sessionId = session.id;
  deadline = session.unlockedUntil;
  expiryTimer = setTimeout(isActive, Math.max(0, deadline - Date.now()));
}

function isActive() {
  if (!sessionId) return false;
  if (Date.now() < deadline) return true;
  // Hide first, then consult storage in case another page renewed the session.
  clearUnlocked();
  refreshAll().catch((err) => setStatus(status, err.message, 'error'));
  return false;
}

async function renderVault() {
  const render = ++view;
  stopCodes();
  stopCodes = () => {};
  ['#v-create', '#v-locked', '#v-unlocked', '#vault-actions'].forEach((s) => show($(s), false));
  $('#v-meta').textContent = '';
  const session = await store.getSession(ctx.backend.id);
  if (render !== view) return;
  if (session) {
    try {
      const state = await ctx.vault.current();
      if (render !== view) return;
      setDeadline(state.session);
      if (isActive()) await renderUnlocked(state, render);
      return;
    } catch (err) {
      if (render !== view) return;
      log.warn('session present but cached vault unusable; showing locked view', err.message);
      clearUnlocked();
      await store.lock(session.id);
      return;
    }
  }
  clearUnlocked();
  const lockedView = view;
  try {
    const next = await ctx.vault.loadForUnlock();
    if (lockedView !== view) return;
    loaded = next;
  } catch (err) {
    if (lockedView !== view) return;
    if (err instanceof NoVaultError) {
      renderCreate();
      show($('#v-create'));
      return;
    }
    throw err;
  }
  $('#v-meta').textContent = 'Locked';
  const usable = ctx.vault.usableKeySlots(loaded.envelope, localRpIds());
  show($('#unlock-key'), usable.length > 0);
  show($('#unlock-local-key'), new Set(usable.map((s) => s.rp_id)).size > 1);
  $('#locked-keys').textContent = usable.length ? `Keys enrolled in this browser: ${keyNames(usable)}.` : '';
  if (!usable.length) setStatus(status, 'No security key is enrolled for this browser yet. Unlock with the recovery code, then add this browser’s key.', 'warn');
  await renderSshBackups(loaded.envelope);
  if (lockedView === view) show($('#v-locked'));
}

// One download per SSH backup: its age file holds the code that unlocks.
async function renderSshBackups(envelope) {
  const slots = envelope.slots.filter((s) => s.type === 'ssh-age');
  show($('#ssh-unlock'), slots.length > 0);
  const rows = await Promise.all(
    slots.map(async (slot) => {
      const { type } = parseSshPublicKey(slot.ssh_key);
      const button = el('button', { class: 'ssh-download', onclick: () => download(`touchcode-ssh-backup-${slugify(slot.label)}.age`, slot.age, 'text/plain') }, 'Download encrypted code');
      return el('div', { class: 'row', style: 'margin:4px 0' }, el('span', { style: 'flex:1' }, `“${slot.label}” `, el('code', {}, `${type} ${await fingerprintOf(slot)}`)), button);
    }),
  );
  $('#ssh-backups').replaceChildren(...rows);
}

const SLOT_TYPE_NAMES = { 'fido2-prf': 'Security key', 'recovery-code': 'Recovery code', 'ssh-age': 'SSH key backup' };

async function renderUnlocked({ envelope, payload, session }, render) {
  show($('#v-unlocked'));
  const entries = payload.entries.filter((e) => !e.deleted).sort((a, b) => displayName(a).localeCompare(displayName(b)));
  const saved = new Date(payload.saved_at ?? envelope.created_at);
  $('#v-meta').textContent = `Version ${envelope.version}, saved ${saved.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })} by ${payload.saved_by ?? 'unknown'}. ${entries.length} ${entries.length === 1 ? 'code' : 'codes'}.`;
  show($('#vault-actions'));
  // Hidden until asked for, so the page can be open (or shared on screen) without showing codes.
  stopCodes = renderCodeList($('#codes'), entries, {
    concealed: true, isActive,
    emptyText: 'No codes yet. Use Add code or Bulk import.',
    actions: (entry) => [
      el('span', { class: 'pill', title: 'Domains where this code may be filled' }, entry.domains.map((d) => (entry.autofill_off?.includes(d) ? `${d} (autofill off)` : d)).join(', ') || 'no domains'),
      el('button', { onclick: () => editDomains(entry) }, 'Domains'),
      el('button', { class: 'danger', onclick: () => busy(null, status, () => deleteEntry(entry)) }, 'Delete'),
    ],
  });

  // "Show all" lasts until the vault locks, across redraws after edits.
  $('#toggle-codes').textContent = allShown ? 'Hide all' : 'Show all';
  if (allShown) stopCodes.revealAll(true);
  show($('#toggle-codes'), entries.length > 0);

  const shared = await hasKeyAccess();
  if (view !== render || !isActive()) return;
  $('#keys-access').textContent = shared ? '' : `Touchcode has no site access to ${SHARED_RP_ID}, the reserved name that lets one key work in every browser, so new keys work only in this browser. Allow it in the extension's site access settings.`;
  show($('#keys-access'), !shared);
  const tbody = $('#slots');
  tbody.replaceChildren();
  const rows = await Promise.all(
    envelope.slots.map(async (slot) => {
      const manageable = slot.type !== 'recovery-code';
      return el('tr', { dataset: { slotId: slot.id, slotType: slot.type, slotName: slot.label } },
        el('td', {}, slot.label, oneBrowserWarning(slot), slot.id === session.slotId ? el('span', { class: 'pill' }, 'in use') : null),
        el('td', {}, SLOT_TYPE_NAMES[slot.type], slot.type === 'ssh-age' ? el('div', { class: 'small' }, el('code', {}, await fingerprintOf(slot))) : keyModel(payload, slot)),
        el('td', { class: 'small muted' }, slot.created_at.slice(0, 10)),
        el('td', {},
          manageable && canShare(slot, envelope) ? el('button', { class: 'share', title: 'Register this key so other browsers can unlock with it too', onclick: (e) => keyAction(e, () => shareKey(slot)) }, 'Use in other browsers') : null,
          manageable ? el('button', { class: 'rename', onclick: () => busy(null, status, () => renameSlot(slot)) }, 'Rename') : null,
          manageable ? el('button', { class: 'danger revoke', onclick: () => busy(null, status, () => revokeSlot(slot)) }, 'Revoke') : null,
        ),
      );
    }),
  );
  if (view === render && isActive()) tbody.replaceChildren(...rows);
}

let editedEntry = null;

function addDomainRow(domain, autofill) {
  const row = el('div', { class: 'domain-row' },
    el('input', { value: domain, placeholder: 'example.com', 'aria-label': 'Domain', autocomplete: 'off', spellcheck: 'false' }),
    el('label', { class: 'check small' }, el('input', { type: 'checkbox' }), 'Autofill'),
    el('button', { type: 'button', onclick: () => row.remove() }, 'Remove'),
  );
  row.querySelector('[type=checkbox]').checked = autofill;
  $('#domains-rows').append(row);
  return row;
}

function editDomains(entry) {
  editedEntry = entry;
  $('#domains-title').textContent = `Domains for ${displayName(entry)}`;
  $('#domains-rows').replaceChildren();
  show($('#domains-error'), false);
  for (const d of entry.domains.length ? entry.domains : ['']) addDomainRow(d, !entry.autofill_off?.includes(d));
  $('#domains-dialog').showModal();
}

async function saveDomains() {
  const autofill = new Map(); // domain -> whether to fill without a click
  for (const row of $('#domains-rows').children) {
    const [domain, check] = row.querySelectorAll('input');
    if (domain.value.trim()) autofill.set(normalizeDomain(domain.value), check.checked);
  }
  assert(autofill.size > 0, 'At least one domain is required.');
  const { id } = editedEntry;
  await ctx.vault.mutate(`edit domains of ${id}`, ({ payload }) => {
    const target = payload.entries.find((e) => e.id === id);
    assert(target, 'That code was deleted on another device.');
    target.domains = [...autofill.keys()];
    target.autofill_off = target.domains.filter((d) => !autofill.get(d));
    target.updated_at = new Date().toISOString();
  });
  $('#domains-dialog').close();
  await renderVault();
  setStatus(status, 'Domains saved.', 'ok');
}

async function deleteEntry(entry) {
  if (!confirm(`Delete ${displayName(entry)}? Make sure 2FA is disabled on the site or you have another way in.`)) return;
  await ctx.vault.mutate(`delete ${entry.id}`, ({ payload }) => {
    payload.entries = payload.entries.filter((e) => e.id !== entry.id);
  });
  await renderVault();
  setStatus(status, `Deleted. Older vault versions in ${ctx.provider.name} and exported files still contain it.`, 'ok');
}

function keyModel(payload, slot) {
  const aaguid = payload.key_models?.[slot.id];
  return aaguid ? el('div', { class: 'small muted', title: 'AAGUID: the key’s model. Every key of the same model has the same one.' }, el('code', {}, aaguid)) : null;
}

// A warning icon for a key that only one browser can use, or null.
function oneBrowserWarning(slot) {
  if (slot.type !== 'fido2-prf' || slot.rp_id === SHARED_RP_ID) return null;
  const here = slot.rp_id === ownRpId();
  const browser = /^[a-p]{32}$/.test(slot.rp_id) ? 'Chrome or Edge' : 'one Firefox install';
  const text = `Works only in ${browser}${here ? ' (this one)' : ''}: it was registered by an older browser or without site access to ${SHARED_RP_ID}. ${here ? 'Press “Use in other browsers” to use it elsewhere too.' : 'To use it here, open the vault there and press “Use in other browsers”.'}`;
  return el('span', { class: 'one-browser', role: 'img', tabindex: '0', title: text, 'aria-label': text }, '⚠');
}

// A key enrolled for this browser's own ID, with no shared copy of the same name yet.
function canShare(slot, envelope) {
  return slot.type === 'fido2-prf' && slot.rp_id === ownRpId() && !envelope.slots.some((s) => s.type === 'fido2-prf' && s.rp_id === SHARED_RP_ID && s.label === slot.label);
}

// Registers the same physical key again under the shared relying party ID, so
// every browser that allows that ID can unlock with it. The vault is unlocked
// here, which is what lets a slot be added. The browser-only slot stays: two
// credentials of one key cannot be linked, so nothing proves the person touched
// the same key, and revoking automatically could lock out the key they meant.
async function shareKey(slot) {
  const { envelope } = await ctx.vault.current();
  const shared = envelope.slots.filter((s) => s.type === 'fido2-prf' && s.rp_id === SHARED_RP_ID);
  setStatus(status, `Touch “${slot.label}” to register it for other browsers. Most keys need a second touch to add it to the vault.`, 'info');
  const started = view;
  const key = await withKey(() => enrollSecurityKey({ label: slot.label, exclude: shared, rpIds: [SHARED_RP_ID] }));
  if (started !== view || !isActive()) {
    key.prfOutput?.fill(0);
    return;
  }
  setUnfinishedKey({ key, done: `“${slot.label}” now works in Chrome, Edge and Firefox 150 or newer, wherever this vault is opened. Its older entry, marked ⚠, still works; revoke it if you like.` });
  await finishKey();
}

async function renameSlot(slot) {
  const input = prompt('New name for this key (shown when unlocking, in every browser):', slot.label);
  if (input === null || input.trim() === slot.label) return;
  await ctx.vault.renameSlot(slot.id, validateKeyName(input.trim()));
  await renderVault();
  setStatus(status, `Key renamed to “${input.trim()}”.`, 'ok');
}

async function revokeSlot(slot) {
  if (!confirm(`Revoke “${slot.label}”? It will no longer open the vault. Everything else that opens it keeps working, and you don’t need it here now.`)) return;
  const { envelope } = await ctx.vault.revokeSlot(slot.id);
  await renderVault();
  setStatus(status, `“${slot.label}” was revoked. ${await offerCleanup(envelope.version)}`, 'ok');
}

async function replaceRecovery() {
  if (!confirm('Create a new recovery code? The current one will no longer open the vault. Your keys and SSH backups keep working.')) return;
  const { bytes, code } = newRecoveryCode();
  if (!confirm(`Save this new recovery code before continuing. Once saved, it replaces the previous code.\n\n${code}`)) return;
  const id = sessionId;
  const { envelope } = await ctx.vault.replaceRecoveryCode(bytes);
  if (id !== sessionId || !isActive()) return;
  $('#new-recovery-code').textContent = code;
  show($('#new-recovery-box'));
  await renderVault();
  setStatus(status, `Recovery code replaced: write down the new one below. ${await offerCleanup(envelope.version)}`, 'ok');
}

// Versions from before a revocation still open with what was revoked.
async function offerCleanup(version) {
  if (!ctx.backend.remove) return `Older vault files and exports still open with it. If it was lost or stolen, delete them yourself, since Touchcode can’t: in ${ctx.provider.name} (${ctx.provider.describe(ctx.config).where}), every file numbered below ${filenameForVersion(version)}.`;
  const { length } = await ctx.vault.olderVersions();
  if (length && confirm(`Delete the ${length} older version(s) of the vault kept in this browser? What you just revoked can still open them.`)) {
    await ctx.vault.deleteOlderVersions();
    return 'Older versions in this browser were deleted. Exported files from before still open with it.';
  }
  return 'Older versions and exported files still open with it.';
}

// ---------------------------------------------------------------- adding one code

const ADD_FIELDS = ['#add-uri', '#add-issuer', '#add-account', '#add-secret', '#add-domains', '#add-qr'];
let addMethod = 'qr-image';

function panelOpen(id) {
  return !$(id).hidden;
}

function togglePanel(id, open) {
  show($(id), open);
  $(`[aria-controls="${id.slice(1)}"]`).setAttribute('aria-expanded', String(open));
}

function openAdd() {
  if (panelOpen('#add-panel')) return closeAdd();
  closeBulk();
  togglePanel('#add-panel', true);
  selectAddMethod(addMethod);
}

// Clears what was typed or scanned: secrets should not outlive the panel.
function closeAdd() {
  scan++;
  stopCamera();
  for (const id of ADD_FIELDS) $(id).value = '';
  $('#add-autofill').checked = true;
  lastGuess = '';
  togglePanel('#add-panel', false);
}

function selectAddMethod(method) {
  addMethod = method;
  for (const tab of document.querySelectorAll('#add-panel [data-method]')) tab.setAttribute('aria-selected', String(tab.dataset.method === method));
  for (const pane of document.querySelectorAll('#add-panel [data-pane]')) show(pane, pane.dataset.pane === method);
  if (method === 'webcam') {
    startCamera().catch((err) => cameraFailed(err.message));
  } else {
    stopCamera();
  }
}

// Suggests a domain from the issuer, and keeps it in step with the issuer
// until the person edits the domains themselves.
let lastGuess = '';
function guessDomains(issuer) {
  const domains = $('#add-domains');
  const current = domains.value.trim();
  if (current && current !== lastGuess) return;
  lastGuess = suggestDomain(issuer ?? '');
  domains.value = lastGuess;
}

function useScannedUri(text) {
  assert(text, 'No QR code found. Try a sharper or closer image, or paste the otpauth:// link instead.');
  assert(text.startsWith('otpauth://'), 'That QR code is not an authenticator setup code (it has no otpauth:// link).');
  const fields = parseOtpauthUri(text);
  $('#add-uri').value = text;
  guessDomains(fields.issuer);
  selectAddMethod('uri');
  setStatus(status, `QR code read: ${displayName(fields)}. Check the domains, then press Save code.`, 'ok');
}

async function readQrFile(file) {
  const request = ++scan;
  const text = await decodeQrFile(file);
  if (request === scan && panelOpen('#add-panel') && isActive()) useScannedUri(text);
}

async function addCode() {
  let fields;
  if (addMethod === 'secret') {
    fields = {
      issuer: $('#add-issuer').value.trim(),
      account: $('#add-account').value.trim(),
      secret: $('#add-secret').value,
      algorithm: $('#add-alg').value,
      digits: Number($('#add-digits').value),
      period: Number($('#add-period').value),
    };
  } else {
    const uri = $('#add-uri').value.trim();
    assert(uri, addMethod === 'uri' ? 'Paste the otpauth:// link first.' : 'Scan a QR code first.');
    fields = parseOtpauthUri(uri);
  }
  const domains = $('#add-domains').value.split(',').map((d) => d.trim()).filter(Boolean);
  assert(domains.length > 0, 'Enter at least one domain, e.g. github.com. Codes are only filled on these domains.');
  const entry = newEntry({ ...fields, domains, autofill: $('#add-autofill').checked });
  log.info('adding entry', { id: entry.id, issuer: entry.issuer, domains: entry.domains, algorithm: entry.algorithm, digits: entry.digits, period: entry.period });
  await ctx.vault.mutate(`add ${entry.id}`, ({ payload }) => {
    payload.entries.push(entry);
  });
  closeAdd();
  await renderVault();
  setStatus(status, `Added ${displayName(entry)}.`, 'ok');
}

// ---------------------------------------------------------------- webcam

const CAMERA_FRAME_MS = 250;
let camera = null; // { stream } while the camera is on
let cameraRequest = 0;

function cameraStatus(text) {
  $('#cam-status').textContent = text;
}

function cameraFailed(message) {
  stopCamera();
  cameraStatus(message);
  show($('#cam-retry'));
}

function explainCameraError(err) {
  switch (err?.name) {
    case 'NotAllowedError': return 'Camera access was refused. Allow the camera for this extension in the browser’s site settings, or use a QR image instead.';
    case 'NotFoundError':
    case 'OverconstrainedError': return 'No camera found. Use a QR image instead.';
    case 'NotReadableError': return 'The camera is in use by another program.';
    default: return `The camera could not be started: ${err?.message ?? err}`;
  }
}

async function startCamera() {
  stopCamera();
  show($('#cam-retry'), false);
  assert(navigator.mediaDevices?.getUserMedia, 'This browser does not offer a camera here. Use a QR image instead.');
  const request = ++cameraRequest;
  cameraStatus('Waiting for the camera…');
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ audio: false, video: { facingMode: 'environment', width: { ideal: 1280 } } });
  } catch (err) {
    throw new Error(explainCameraError(err));
  }
  // The tab or panel may have been left while the browser asked for permission.
  if (request !== cameraRequest) {
    stream.getTracks().forEach((t) => t.stop());
    return;
  }
  const video = $('#cam-video');
  video.srcObject = stream;
  show(video);
  const session = { stream };
  camera = session;
  await video.play();
  cameraStatus('Hold the QR code up to the camera.');
  log.debug('camera on', { tracks: stream.getVideoTracks().map((t) => t.label) });
  while (camera === session) {
    await new Promise((r) => setTimeout(r, CAMERA_FRAME_MS));
    if (camera !== session) return;
    if (!video.videoWidth) continue;
    const text = await decodeQr(pixelsOf(video, video.videoWidth, video.videoHeight));
    if (camera !== session || !text) continue;
    if (!text.startsWith('otpauth://')) {
      cameraStatus('That QR code is not an authenticator setup code. Hold up the one the site shows for two-factor setup.');
      continue;
    }
    stopCamera();
    cameraStatus('');
    try {
      useScannedUri(text);
    } catch (err) {
      cameraFailed(err.message.replace(/^Assertion failed: /, ''));
    }
    return;
  }
}

function stopCamera() {
  cameraRequest++;
  if (!camera) return;
  camera.stream.getTracks().forEach((t) => t.stop());
  camera = null;
  const video = $('#cam-video');
  video.srcObject = null;
  show(video, false);
  log.debug('camera off');
}

// ---------------------------------------------------------------- creation

// Creation state lives only in memory on this page.
let pendingKeys = [];
let pendingRecovery = null;

function clearCreation() {
  for (const key of pendingKeys) key.prfOutput?.fill(0);
  pendingKeys = [];
  pendingRecovery?.bytes.fill(0);
  pendingRecovery = null;
  $('#create-code').textContent = '';
  $('#create-confirm').value = '';
  $('#create-keys').replaceChildren();
  show($('#create-step2'), false);
}

function renderCreate() {
  const list = $('#create-keys');
  list.replaceChildren(...pendingKeys.map((k) => el('li', {}, k.label)));
  show(list, pendingKeys.length > 0);
  $('#create-enroll').textContent = pendingKeys.length ? 'Enroll another key' : 'Enroll security key';
  show($('#create-step2'), pendingKeys.length > 0);
}

async function createEnroll() {
  const label = validateKeyName($('#create-label').value.trim() || `Security key ${pendingKeys.length + 1}`);
  assert(!pendingKeys.some((k) => k.label === label), 'Give each key its own name so you can tell them apart.');
  const started = view;
  const key = await withKey(() => enrollSecurityKey({ label, exclude: pendingKeys.map((k) => ({ rp_id: k.rpId, credential_id: toBase64Url(k.credentialId) })) }));
  if (started !== view) {
    key.prfOutput?.fill(0);
    return;
  }
  pendingKeys.push(key);
  if (!pendingRecovery) {
    pendingRecovery = newRecoveryCode();
    $('#create-code').textContent = pendingRecovery.code;
  }
  $('#create-label').value = '';
  renderCreate();
  setStatus(status, `Enrolled “${label}”. Enroll another key, or save the recovery code and create the vault.`, 'ok');
}

async function createFinish() {
  assert(pendingKeys.length && pendingRecovery, 'Enroll a key first.');
  const lastGroup = pendingRecovery.code.split('-').pop();
  assert($('#create-confirm').value.trim().toUpperCase() === lastGroup, 'That does not match the last group of the recovery code.');
  await withKey(() =>
    ctx.vault.createVault({
      keys: pendingKeys,
      recoveryCodeBytes: pendingRecovery.bytes,
      onTouch: (label) => setStatus(status, `Touch “${label}” now. If a different key blinks, unplug that one and try again.`, 'info'),
    }),
  );
  clearCreation();
  await renderVault();
  setStatus(status, 'Vault created and unlocked.', 'ok');
}

// ---------------------------------------------------------------- keys

// { key, done }: a key the browser has registered but whose slot is not saved.
// Kept so that a failed second touch (for example because another connected key
// answered, which ends the browser's request) can be retried on its own.
let unfinishedKey = null;

function setUnfinishedKey(next) {
  if (unfinishedKey && !next) {
    unfinishedKey.key.prfOutput?.fill(0);
    $('#key-unfinished-name').textContent = '';
  }
  unfinishedKey = next;
  show($('#key-unfinished'), false);
}

async function finishKey() {
  const { key, done } = unfinishedKey;
  if (!key.prfOutput) setStatus(status, `“${key.label}” is registered. Touch it once more to add it to the vault. If a different key blinks, unplug that one.`, 'info');
  try {
    await ctx.vault.addSecurityKeySlot(key);
  } catch (err) {
    if (unfinishedKey?.key !== key) throw err; // discarded, or locked, meanwhile
    $('#key-unfinished-name').textContent = `“${key.label}”`;
    show($('#key-unfinished'));
    if (err instanceof DOMException) throw new Error(`“${key.label}” is registered, but it did not answer the second request. If you have other security keys plugged in, unplug them and press Finish adding. If it never blinks on its own, this browser can't unlock with it; some fingerprint keys work only in Firefox.`);
    throw err;
  }
  if (unfinishedKey?.key !== key) return;
  setUnfinishedKey(null);
  await renderVault();
  setStatus(status, done, 'ok');
}

async function addKey() {
  const label = validateKeyName($('#newkey-label').value.trim() || `${browserLabel()} key`);
  const { envelope } = await ctx.vault.current();
  assert(!envelope.slots.some((s) => s.label === label), `A key named “${label}” already exists. Give this one its own name.`);
  const enrolledHere = ctx.vault.usableKeySlots(envelope, localRpIds());
  const started = view;
  const key = await withKey(() => enrollSecurityKey({ label, exclude: enrolledHere }));
  if (started !== view || !isActive()) {
    key.prfOutput?.fill(0);
    return;
  }
  $('#newkey-label').value = '';
  setUnfinishedKey({ key, done: `Added key “${label}”.` });
  await finishKey();
}

async function addSsh() {
  const { slot } = await ctx.vault.addSshKeySlot($('#ssh-key').value, $('#ssh-label').value);
  $('#ssh-key').value = '';
  $('#ssh-label').value = '';
  await renderVault();
  setStatus(status, `Added SSH key backup “${slot.label}” (${await fingerprintOf(slot)}). To test it, lock the vault and follow “Get the code from an SSH key backup”.`, 'ok');
}

// ---------------------------------------------------------------- export / import

async function exportVault() {
  const file = await ctx.vault.exportLatest(({ version, cachedAt }) =>
    confirm(`Offline. Export cached version ${version} from ${new Date(cachedAt).toLocaleString()}? It may be missing newer changes.`));
  if (!file) return;
  const { filename, bytes } = file;
  download(filename, bytes, 'application/json');
  setStatus(status, `Exported ${filename}. It is encrypted; keep it with your recovery code somewhere safe.`, 'ok');
}

async function importVault(input) {
  const file = input.files[0];
  input.value = '';
  if (!file) return;
  const envelope = parseVaultFile(new Uint8Array(await file.arrayBuffer()));
  log.info('importing vault file', { version: envelope.version, bytes: file.size });
  let result;
  try {
    result = await withKey(() => ctx.vault.importEnvelope(envelope, { rpIds: localRpIds() }));
  } catch (err) {
    if (!(err instanceof ForeignVaultError)) throw err;
    const code = prompt(`${err.message} Enter that code to add the file’s codes to this vault:`);
    if (!code) return;
    result = await ctx.vault.importEnvelope(envelope, { recoveryCode: code });
  }
  const messages = {
    stored: `Imported vault version ${result.version}.`,
    merged: `Added ${result.added} code(s) from the file.`,
    unchanged: 'This vault already has every code in that file.',
  };
  if (result.divergent) {
    setStatus(status, `Could not confirm shared history. Added ${result.added} missing codes and kept this vault’s credentials, domains and edits. Review both copies for conflicts.`, 'warn');
  } else {
    setStatus(status, messages[result.result], 'ok');
  }
  await renderVault();
}

// ---------------------------------------------------------------- bulk import

// Parsed accounts under review. Secrets stay in this variable, never in the DOM.
let bulk = null;

function endBulk() {
  bulkRead++;
  bulk = null;
  $('#bulk-rows').replaceChildren();
  show($('#bulk-review'), false);
}

function openBulk() {
  if (panelOpen('#bulk-panel')) return closeBulk();
  closeAdd();
  togglePanel('#bulk-panel', true);
}

function closeBulk() {
  endBulk();
  togglePanel('#bulk-panel', false);
}

async function readBulkFile(input) {
  const file = input.files[0];
  input.value = '';
  if (!file) return;
  endBulk();
  const request = bulkRead;
  if (!await store.touchSession(sessionId)) return;
  const { importer, items, skipped } = parseAuthenticatorExport(new Uint8Array(await file.arrayBuffer()));
  const { payload } = await ctx.vault.current();
  if (bulkRead !== request || !isActive()) return;
  const have = new Set(payload.entries.map((e) => e.secret));
  const rows = items.map((item) => {
    let secret = null;
    try {
      secret = normalizeSecret(item.secret);
    } catch (err) {
      skipped.push({ name: displayName(item) || 'unnamed', reason: err.message.replace(/^Assertion failed: /, '') });
      return null;
    }
    const duplicate = have.has(secret);
    const checkbox = el('input', { type: 'checkbox', checked: !duplicate, disabled: duplicate, 'aria-label': `Import ${displayName(item)}` });
    const domains = el('input', { placeholder: duplicate ? 'already in this vault' : 'example.com', value: duplicate ? null : suggestDomain(item.issuer), disabled: duplicate });
    const row = el('tr', {}, el('td', {}, checkbox), el('td', {}, el('strong', {}, item.issuer || item.account), item.issuer && item.account ? el('div', { class: 'small muted' }, item.account) : null), el('td', {}, domains));
    return { item: { ...item, secret }, checkbox, domains, row, duplicate };
  }).filter(Boolean);
  bulk = { importer, rows };
  $('#bulk-rows').replaceChildren(...rows.map((r) => r.row));
  const duplicates = rows.filter((r) => r.duplicate).length;
  const notes = [`${importer.name}: ${rows.length} code(s) found`];
  if (duplicates) notes.push(`${duplicates} already in this vault`);
  if (skipped.length) notes.push(`${skipped.length} skipped (${skipped.map((s) => `${s.name}: ${s.reason}`).join('; ')})`);
  $('#bulk-summary').textContent = `${notes.join(', ')}. Domains are guessed from each name (name + .com): check them, since Fill is offered on exactly these sites. Clear one to make that code copy-only.`;
  $('#bulk-all').checked = rows.some((r) => !r.duplicate);
  show($('#bulk-review'), rows.length > 0);
  log.info('authenticator export read', { importer: importer.id, found: rows.length, duplicates, skipped: skipped.length });
  if (!rows.length) setStatus(status, `No codes to import. ${notes.join(', ')}.`, 'warn');
}

async function saveBulk() {
  assert(bulk, 'Choose an export file first.');
  const entries = [];
  for (const r of bulk.rows.filter((row) => row.checkbox.checked && !row.duplicate)) {
    const domains = r.domains.value.split(',').map((d) => d.trim()).filter(Boolean);
    try {
      entries.push(newEntry({ ...r.item, domains }));
    } catch (err) {
      r.domains.focus();
      throw new Error(`${displayName(r.item)}: ${err.message.replace(/^Assertion failed: /, '')}`);
    }
  }
  assert(entries.length > 0, 'Select at least one code to import.');
  const { added, duplicates } = await ctx.vault.addEntries(entries, `import from ${bulk.importer.name}`);
  const copyOnly = entries.filter((e) => e.domains.length === 0).length;
  closeBulk();
  await renderVault();
  setStatus(status, `Imported ${added} code(s)${duplicates ? `, ${duplicates} already present` : ''}.${copyOnly ? ` ${copyOnly} have no domains, so they can be copied but not filled; add domains with each code’s Domains button.` : ''} Delete the export file: it is not encrypted.`, 'ok');
}

// ---------------------------------------------------------------- settings

async function renderSettings() {
  const s = await store.getSettings();
  $('#autolock').value = s.autoLockMinutes;
  $('#loglevel').value = s.logLevel;
}

// ---------------------------------------------------------------- wiring

async function refreshAll() {
  ctx = await loadContext();
  renderStorage();
  await renderVault();
}

function on(id, fn) {
  $(id).addEventListener('click', (e) => busy(e.currentTarget, status, fn));
}

// For buttons that touch a security key: asks for access to the shared relying
// party while the click still counts as user input, before anything else awaits.
function keyAction(event, fn) {
  const access = requestKeyAccess();
  return busy(event.currentTarget, status, async () => {
    await access;
    return fn();
  });
}

function onKey(id, fn) {
  $(id).addEventListener('click', (e) => keyAction(e, fn));
}

async function main() {
  await store.initLogging();
  log.info('vault page loaded', { origin: location.origin, rpIds: localRpIds() });
  renderProviderForms();
  on('#storage-test', async () => {
    const result = await ctx.provider.check(ctx.config, providerEnv());
    setStatus(status, result.message, result.level);
  });
  on('#storage-disconnect', stopUsingProvider);
  onKey('#create-enroll', createEnroll);
  onKey('#create-finish', createFinish);
  onKey('#unlock-key', async () => {
    await withKey(() => ctx.vault.unlockWithSecurityKey(loaded, localRpIds()));
    await renderVault();
    setStatus(status, 'Unlocked.', 'ok');
  });
  on('#unlock-local-key', async () => {
    await withKey(() => ctx.vault.unlockWithSecurityKey(loaded, [ownRpId()]));
    await renderVault();
    setStatus(status, 'Unlocked with a browser-only key.', 'ok');
  });
  on('#unlock-code-btn', async () => {
    await ctx.vault.unlockWithRecoveryCode(loaded, $('#unlock-code').value);
    $('#unlock-code').value = '';
    await renderVault();
    setStatus(status, 'Unlocked with recovery code. Consider adding this browser’s security key below.', 'ok');
  });
  on('#refresh', async () => {
    await ctx.vault.refresh();
    await renderVault();
    setStatus(status, 'Synced.', 'ok');
  });
  on('#lock', async () => {
    clearUnlocked();
    await store.lock();
    await renderVault();
  });
  $('#add-open').addEventListener('click', openAdd);
  $('#bulk-open').addEventListener('click', openBulk);
  on('#add-cancel', async () => closeAdd());
  for (const tab of document.querySelectorAll('#add-panel [data-method]')) {
    tab.addEventListener('click', () => selectAddMethod(tab.dataset.method));
  }
  $('#cam-retry').addEventListener('click', () => selectAddMethod('webcam'));
  $('#add-uri').addEventListener('input', () => {
    try {
      guessDomains(parseOtpauthUri($('#add-uri').value.trim()).issuer);
    } catch {
      // Reported when the code is saved.
    }
  });
  $('#add-issuer').addEventListener('input', (e) => guessDomains(e.target.value));
  document.addEventListener('paste', (e) => {
    const image = [...(e.clipboardData?.files ?? [])].find((f) => f.type.startsWith('image/'));
    if (!image || !panelOpen('#add-panel') || e.target.closest?.('input, textarea')) return;
    e.preventDefault();
    busy(null, status, () => readQrFile(image));
  });
  // A camera left running in a background tab would keep its light on.
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) isActive();
    if (document.hidden && camera) cameraFailed('Camera paused while this tab was hidden.');
  });
  on('#add', addCode);
  $('#toggle-codes').addEventListener('click', () => {
    allShown = !allShown;
    $('#toggle-codes').textContent = allShown ? 'Hide all' : 'Show all';
    stopCodes.revealAll?.(allShown);
  });
  $('#domains-more').addEventListener('click', () => addDomainRow('', true).querySelector('input').focus());
  $('#domains-cancel').addEventListener('click', () => $('#domains-dialog').close());
  $('#domains-form').addEventListener('submit', (e) => {
    e.preventDefault();
    show($('#domains-error'), false);
    busy($('#domains-save'), $('#domains-error'), saveDomains);
  });
  onKey('#add-key', addKey);
  onKey('#key-finish', finishKey);
  on('#key-discard', async () => setUnfinishedKey(null));
  on('#new-recovery', replaceRecovery);
  on('#export', exportVault);
  on('#add-ssh', addSsh);
  $('#bulk-help').textContent = `Supported: ${IMPORTERS.map((i) => `${i.name}. ${i.help}`).join(' ')}`;
  $('#bulk-file').addEventListener('change', (e) => busy(null, status, () => readBulkFile(e.target)));
  $('#bulk-all').addEventListener('change', (e) => {
    for (const r of bulk?.rows ?? []) {
      if (!r.duplicate) r.checkbox.checked = e.target.checked;
    }
  });
  on('#bulk-save', saveBulk);
  on('#bulk-cancel', async () => closeBulk());
  for (const id of ['#import-new', '#import-merge']) {
    $(id).addEventListener('change', (e) => busy(null, status, () => importVault(e.target)));
  }
  on('#save-settings', async () => {
    await store.setSettings({ autoLockMinutes: Number($('#autolock').value), logLevel: $('#loglevel').value });
    setStatus(status, 'Settings saved.', 'ok');
  });
  $('#add-qr').addEventListener('change', (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (file) busy(null, status, () => readQrFile(file));
  });
  // Typing in the import review counts as working on the vault.
  let lastTouch = 0;
  $('#bulk-rows').addEventListener('input', () => {
    if (Date.now() - lastTouch < 15_000) return;
    lastTouch = Date.now();
    store.touchSession(sessionId).catch((err) => log.warn('could not postpone auto-lock', err.message));
  });
  window.addEventListener('pageshow', isActive);
  window.addEventListener('focus', isActive);
  ext().storage.onChanged.addListener((changes, area) => {
    if (switching) return;
    const change = area === 'session' && changes['tc.session'];
    if (change?.newValue?.id && change.newValue.id === sessionId) {
      setDeadline(change.newValue);
      return;
    }
    if (change || (area === 'local' && 'tc.config' in changes)) {
      clearUnlocked();
      refreshAll().catch((err) => setStatus(status, err.message, 'error'));
    }
  });

  await renderSettings();
  await refreshAll();
}

main().catch((err) => {
  log.error('vault page failed', err);
  setStatus(status, err.message, 'error');
});
