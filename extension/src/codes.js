// Opened by the toolbar button for one tab. Every opening takes a touch: the
// vault is decrypted into this window's memory only, never into the session
// that the settings page uses, and is gone when the window closes. On a site
// that has codes, only those are kept.
import { ext } from './lib/ext.js';
import { createLogger } from './lib/log.js';
import * as store from './lib/store.js';
import { loadContext } from './lib/context.js';
import { $, el, show, setStatus, busy, renderCodeList } from './lib/ui.js';
import { autofillDomain, eligibleTabHostname, entryMatchesHostname, selectForSite } from './lib/domain.js';
import { base32Decode } from './lib/base32.js';
import { totp } from './lib/totp.js';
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

function keepOpen() {
  clearTimeout(keepOpen.timer);
  keepOpen.timer = setTimeout(() => window.close(), OPEN_MS);
}

// askForOthers() opens the vault again without a site filter; it is called
// when the first opening left the other codes out of memory.
function codesView(tab, hostname, askForOthers) {
  let matches = [];
  let others = [];
  let withheld = 0;
  let showAll = false;
  let stops = [];

  const fill = async (entry, code) => {
    const result = await fillInTab(tab.id, code, entry.domains);
    if (result.filled) {
      window.close();
      return true;
    }
    setStatus(status, result.reason === 'no_field' ? 'No code field found on the page. Click the field and try again, or copy the code.' : 'That page is not one of this code’s domains.', 'warn');
    return false;
  };
  // Fills without showing the code, when exactly one code is for this site: with
  // two accounts, only the person knows which. Returns whether it filled.
  const autofill = async () => {
    const domain = matches.length === 1 ? autofillDomain(matches[0], hostname) : null;
    if (!domain) return false;
    try {
      const { code } = await totp(base32Decode(matches[0].secret), matches[0]);
      const result = await fillInTab(tab.id, code, [domain], { auto: true });
      if (result.filled) return true;
      log.info('not filled automatically', { reason: result.reason });
    } catch (err) {
      log.warn('automatic fill failed', err?.message);
    }
    setStatus(status, 'No code field was recognized, so nothing was filled. Click the field on the page and press Fill, or copy the code.', 'warn');
    return false;
  };
  // Codes for other sites are not even rendered until asked for, so they are
  // not on screen (or in a screenshot) while filling this one.
  const render = () => {
    stops.forEach((stop) => stop());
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
  const revealOthers = () => {
    showAll = true;
    log.info('showing all codes', { count: others.length });
    show($('#show-all'), false);
    show($('#all'));
    render();
    $('#search').focus();
  };

  $('#codes').addEventListener('click', (e) => {
    if (e.target.closest('.code')) setTimeout(() => window.close(), COPIED_CLOSE_MS);
  });
  $('#show-all').addEventListener('click', (e) => (withheld ? askForOthers(e) : revealOthers()));
  $('#search').addEventListener('input', render);

  return async (payload) => {
    keepOpen();
    const live = payload.entries.filter((e) => !e.deleted).sort((x, y) => displayName(x).localeCompare(displayName(y)));
    matches = hostname ? live.filter((e) => entryMatchesHostname(e, hostname)) : [];
    others = live.filter((e) => !matches.includes(e));
    const reopened = withheld > 0;
    withheld = payload.withheld ?? 0;
    if (!reopened && (await autofill())) {
      setStatus(status, 'Code filled.', 'ok');
      window.close();
      return;
    }
    show($('#touch'), false);
    show($('#codes'));
    log.info('codes shown', { matches: matches.length, others: others.length, withheld, hostname });
    const count = others.length + withheld;
    if (!count && !matches.length) {
      $('#no-match').textContent = 'No codes yet. Add some in Manage.';
    } else if (!matches.length) {
      $('#no-match').textContent = hostname ? `No code is set up for ${hostname}.` : 'This tab is not a website a code can be filled on.';
    }
    show($('#no-match'), !matches.length);
    $('#show-all').textContent = `${matches.length ? 'Show other codes' : 'Show all codes'} (${count})${withheld ? ' · unlock again' : ''}`;
    show($('#show-all'), count > 0);
    if (reopened) {
      revealOthers();
      return;
    }
    render();
    if (matches.length) {
      stops[0].painted.then(() => document.querySelector('#matches button.primary')?.focus());
    } else {
      $('#show-all').focus();
    }
  };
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
  const hostname = eligibleTabHostname(tab?.url);
  // On a site with codes, the other codes are dropped right after decrypting;
  // showing them takes another touch.
  let select = hostname ? selectForSite(hostname) : undefined;
  const keyNames = slots.length === 1 ? `“${slots[0].label}”` : `any of: ${slots.map((s) => `“${s.label}”`).join(', ')}`;
  const prompt = (what) => {
    $('#touch-prompt').textContent = slots.length
      ? `Touch ${keyNames} ${what}.`
      : 'No security key is enrolled for this browser. Use the recovery code, or add this browser’s key in Manage.';
  };
  prompt('to get a code');
  show($('#touch'));
  show($('#touch-key'), slots.length > 0);

  let opened = null; // 'key' or 'code'
  const withKey = async () => {
    try {
      const payload = await ctx.vault.openWithSecurityKey(loaded, rpIds, { select });
      opened = 'key';
      await showPayload(payload);
    } catch (err) {
      throw new Error(err instanceof DOMException ? explainWebauthnError(err) : err.message);
    }
  };
  const showPayload = codesView(tab, hostname, (event) => {
    select = undefined;
    if (opened === 'code') {
      prompt('to show the other codes, or enter the code again');
      show($('#codes'), false);
      show($('#touch'));
      $('#code').closest('details').open = true;
      $('#code').focus();
      return;
    }
    const access = requestKeyAccess();
    busy(event.currentTarget, status, async () => {
      await access;
      await withKey();
    });
  });
  $('#touch-key').addEventListener('click', (e) => {
    const access = requestKeyAccess();
    busy(e.currentTarget, status, async () => {
      await access;
      await withKey();
    });
  });
  $('#use-code').addEventListener('click', (e) =>
    busy(e.currentTarget, status, async () => {
      const payload = await ctx.vault.openWithRecoveryCode(loaded, $('#code').value, { select });
      $('#code').value = '';
      opened = 'code';
      await showPayload(payload);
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
