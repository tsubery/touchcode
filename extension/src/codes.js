// Opened by the toolbar button for one tab. Every opening takes a touch: the
// vault is decrypted into this window's memory only, never into the session
// that the settings page uses, and is gone when the window closes.
import { ext } from './lib/ext.js';
import { createLogger } from './lib/log.js';
import * as store from './lib/store.js';
import { loadContext } from './lib/context.js';
import { $, el, show, setStatus, busy, renderCodeList } from './lib/ui.js';
import { eligibleTabHostname, entryMatchesHostname } from './lib/domain.js';
import { fillInTab } from './lib/fill.js';
import { displayName } from './lib/otpauth.js';
import { explainWebauthnError, localRpIds, requestKeyAccess } from './lib/webauthn.js';
import { NoVaultError } from './lib/vault-service.js';

const log = createLogger('codes');
const status = $('#status');
const OPEN_MS = 2 * 60_000;
const COPIED_CLOSE_MS = 700;

async function targetTab() {
  const id = Number(new URLSearchParams(location.search).get('tab'));
  if (!Number.isInteger(id) || id <= 0) return null;
  try {
    return await ext().tabs.get(id);
  } catch (err) {
    log.info('target tab is gone', err?.message);
    return null;
  }
}

function showCodes(entries, tab) {
  show($('#touch'), false);
  show($('#codes'));
  setTimeout(() => window.close(), OPEN_MS);
  $('#codes').addEventListener('click', (e) => {
    if (e.target.closest('.code')) setTimeout(() => window.close(), COPIED_CLOSE_MS);
  });
  const hostname = eligibleTabHostname(tab?.url);
  const live = entries.filter((e) => !e.deleted).sort((a, b) => displayName(a).localeCompare(displayName(b)));
  const matches = hostname ? live.filter((e) => entryMatchesHostname(e, hostname)) : [];
  log.info('codes shown', { total: live.length, matches: matches.length, hostname });

  const fill = async (entry, code) => {
    const result = await fillInTab(tab.id, code, entry.domains);
    if (result.filled) {
      window.close();
      return true;
    }
    setStatus(status, result.reason === 'no_field' ? 'No code field found on the page. Click the field and try again, or copy the code.' : 'That page is not one of this code’s domains.', 'warn');
    return false;
  };
  // Codes for other sites are not even rendered until asked for, so they are
  // not on screen (or in a screenshot) while filling this one.
  const others = live.filter((e) => !matches.includes(e));
  let showAll = false;
  let stops = [];
  const render = () => {
    stops.forEach((s) => s());
    stops = [];
    $('#matches').replaceChildren();
    if (matches.length) {
      const inner = el('div');
      $('#matches').append(el('div', { class: 'match' }, el('p', { class: 'small muted' }, `For ${hostname}`), inner));
      stops.push(renderCodeList(inner, matches, {
        actions: (entry, code) => el('button', { class: 'primary', onclick: (e) => busy(e.currentTarget, status, () => fill(entry, code)) }, 'Fill'),
      }));
    }
    if (!showAll) return;
    const query = $('#search').value.trim().toLowerCase();
    const rest = others.filter((e) => !query || displayName(e).toLowerCase().includes(query) || e.domains.some((d) => d.includes(query)));
    stops.push(renderCodeList($('#list'), rest, { emptyText: query ? 'No code matches the search.' : '' }));
  };
  if (!live.length) {
    $('#no-match').textContent = 'No codes yet. Add some in Manage.';
  } else if (!matches.length) {
    $('#no-match').textContent = hostname ? `No code is set up for ${hostname}.` : 'This tab is not a website a code can be filled on.';
  }
  show($('#no-match'), !matches.length);
  $('#show-all').textContent = matches.length ? `Show other codes (${others.length})` : `Show all codes (${others.length})`;
  show($('#show-all'), others.length > 0);
  $('#show-all').addEventListener('click', () => {
    showAll = true;
    log.info('showing all codes', { count: others.length });
    show($('#show-all'), false);
    show($('#all'));
    render();
    $('#search').focus();
  });
  $('#search').addEventListener('input', render);
  render();
  $(matches.length ? '#matches button.primary' : '#show-all')?.focus();
}

async function main() {
  await store.initLogging();
  $('#manage').addEventListener('click', () => ext().runtime.openOptionsPage());
  $('#setup').addEventListener('click', () => ext().runtime.openOptionsPage());

  const [ctx, tab] = await Promise.all([loadContext(), targetTab()]);
  let loaded;
  try {
    loaded = await ctx.vault.loadForUnlock();
  } catch (err) {
    if (!(err instanceof NoVaultError)) throw err;
    show($('#unconfigured'));
    return;
  }
  if (loaded.source === 'cache') setStatus(status, 'Offline: using the cached copy of the vault.', 'warn');
  const rpIds = localRpIds();
  const slots = ctx.vault.usableKeySlots(loaded.envelope, rpIds);
  show($('#touch'));
  show($('#touch-key'), slots.length > 0);
  $('#touch-prompt').textContent = slots.length
    ? `Touch ${slots.length === 1 ? `“${slots[0].label}”` : `any of: ${slots.map((s) => `“${s.label}”`).join(', ')}`} to get a code.`
    : 'No security key is enrolled for this browser. Use the recovery code, or add this browser’s key in Manage.';

  let opened = false;
  const withKey = async () => {
    try {
      const payload = await ctx.vault.openWithSecurityKey(loaded, rpIds);
      opened = true;
      showCodes(payload.entries, tab);
    } catch (err) {
      throw new Error(err instanceof DOMException ? explainWebauthnError(err) : err.message);
    }
  };
  $('#touch-key').addEventListener('click', (e) => {
    const access = requestKeyAccess();
    busy(e.currentTarget, status, async () => {
      await access;
      await withKey();
    });
  });
  $('#use-code').addEventListener('click', (e) =>
    busy(e.currentTarget, status, async () => {
      const payload = await ctx.vault.openWithRecoveryCode(loaded, $('#code').value);
      $('#code').value = '';
      opened = true;
      showCodes(payload.entries, tab);
    }),
  );
  if (!slots.length) return;
  $('#touch-key').focus();
  // Ask for the touch straight away; the button is there if this is cancelled
  // or needs access to be granted first.
  busy($('#touch-key'), status, () => (opened ? null : withKey()));
}

main().catch((err) => {
  log.error('codes window failed', err);
  setStatus(status, err.message, 'error');
});
