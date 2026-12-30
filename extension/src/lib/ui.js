// Small DOM helpers shared by the codes window and the vault page.
import { assert } from './assert.js';
import { base32Decode } from './base32.js';
import { totp } from './totp.js';
import { displayName } from './otpauth.js';
import { createLogger } from './log.js';

const log = createLogger('ui');

export function $(selector, root = document) {
  const node = root.querySelector(selector);
  assert(node, `missing element ${selector}`);
  return node;
}

// el('button', { class: 'x', onclick }, 'text', child)
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (k === 'class') node.className = v;
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else node.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

export function show(node, visible = true) {
  node.hidden = !visible;
}

export function setStatus(node, message, kind = 'info') {
  node.textContent = message ?? '';
  node.className = `status ${kind}`;
  node.hidden = !message;
  if (message) log[kind === 'error' ? 'error' : kind === 'warn' ? 'warn' : 'info']('status:', message);
}

// Runs an async UI action, disabling the button and reporting errors.
export async function busy(button, statusNode, fn) {
  const label = button?.textContent;
  if (button) {
    button.disabled = true;
    button.textContent = '…';
  }
  try {
    return await fn();
  } catch (err) {
    log.error('action failed', err);
    if (statusNode) setStatus(statusNode, err?.message ?? String(err), 'error');
    return undefined;
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = label;
    }
  }
}

// Renders a live list of codes. Returns a stop() function.
// options.actions(entry, code) may return extra nodes (e.g. a Fill button);
// code is null while the row's code is hidden.
// options.concealed: codes start hidden and are not even computed; clicking one
// shows it, and stop.revealAll(on) shows or hides them all.
export function renderCodeList(container, entries, { actions, emptyText = 'No codes yet.', concealed = false, isActive = () => true } = {}) {
  container.replaceChildren();
  container.classList.add('code-list');
  let timer;
  const decoded = new Map();
  const stop = () => {
    if (stopped) return;
    stopped = true;
    clearTimeout(timer);
    for (const bytes of decoded.values()) bytes.fill(0);
    decoded.clear();
    container.replaceChildren();
    stop.revealAll = () => {};
  };
  stop.revealAll = () => {};
  stop.painted = Promise.resolve();
  let stopped = false;
  if (entries.length === 0) {
    container.append(el('p', { class: 'muted' }, emptyText));
    return stop;
  }
  for (const e of entries) decoded.set(e.id, base32Decode(e.secret));
  const rows = entries.map((entry) => {
    const codeNode = el('button', { class: 'code' }, '------');
    const timer = el('span', { class: 'timer' });
    const extra = el('span', { class: 'row-actions' });
    const row = { entry, codeNode, timer, extra, lastCounter: null, revealed: !concealed, painted: null };
    codeNode.addEventListener('click', async () => {
      if (stopped || !isActive()) return;
      if (!row.revealed) {
        row.revealed = true;
        log.info('showing code', { entry: entry.id });
        await paint();
        return;
      }
      const code = codeNode.dataset.code;
      if (!code) return;
      await navigator.clipboard.writeText(code);
      codeNode.classList.add('copied');
      setTimeout(() => codeNode.classList.remove('copied'), 800);
      log.info('copied code', { entry: entry.id });
    });
    container.append(
      el(
        'div',
        { class: 'code-row', dataset: { entryId: entry.id } },
        el('div', { class: 'who' }, el('strong', {}, entry.issuer || entry.account), entry.issuer && entry.account ? el('span', { class: 'muted' }, entry.account) : null),
        codeNode,
        timer,
        extra,
      ),
    );
    return row;
  });

  const setActions = (r, code) => {
    if (!actions) return;
    // They are rebuilt for every new code, which would drop the keyboard focus.
    const focused = [...r.extra.children].indexOf(document.activeElement);
    r.extra.replaceChildren(...[actions(r.entry, code)].flat().filter(Boolean));
    if (focused >= 0) r.extra.children[focused]?.focus();
  };
  const hide = (r) => {
    r.painted = 'hidden';
    r.lastCounter = null;
    delete r.codeNode.dataset.code;
    r.codeNode.textContent = '••• •••';
    r.codeNode.title = 'Show code';
    r.codeNode.setAttribute('aria-label', `Show code for ${displayName(r.entry)}`);
    r.timer.textContent = '';
    r.timer.classList.remove('low');
    setActions(r, null);
  };
  async function paint() {
    for (const r of rows) {
      if (stopped || !isActive()) return;
      if (!r.revealed) {
        if (r.painted !== 'hidden') hide(r);
        continue;
      }
      if (r.painted !== 'shown') {
        r.painted = 'shown';
        r.codeNode.title = 'Copy code';
        r.codeNode.setAttribute('aria-label', `Copy code for ${displayName(r.entry)}`);
      }
      try {
        const { code, counter, remainingSeconds } = await totp(decoded.get(r.entry.id), r.entry);
        if (stopped || !isActive() || !r.revealed) return;
        r.timer.textContent = `${remainingSeconds}s`;
        r.timer.classList.toggle('low', remainingSeconds <= 5);
        if (counter !== r.lastCounter) {
          r.lastCounter = counter;
          r.codeNode.dataset.code = code;
          r.codeNode.textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
          setActions(r, code);
        }
      } catch (err) {
        r.codeNode.textContent = 'error';
        log.error('code generation failed', { entry: r.entry.id, error: err.message });
      }
    }
  }
  const tick = async () => {
    await paint();
    if (!stopped && isActive()) timer = setTimeout(tick, 1000 - (Date.now() % 1000) + 5);
  };
  // Actions appear only once a code is computed, so wait for this before focusing one.
  stop.painted = tick();
  stop.revealAll = (on) => {
    for (const r of rows) r.revealed = on;
    return paint();
  };
  return stop;
}
