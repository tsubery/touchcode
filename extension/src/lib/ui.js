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
// options.actions(entry, code) may return extra nodes (e.g. a Fill button).
export function renderCodeList(container, entries, { actions, emptyText = 'No codes yet.' } = {}) {
  container.replaceChildren();
  if (entries.length === 0) {
    container.append(el('p', { class: 'muted' }, emptyText));
    return () => {};
  }
  const decoded = new Map(entries.map((e) => [e.id, base32Decode(e.secret)]));
  const rows = entries.map((entry) => {
    const codeNode = el('button', { class: 'code', title: 'Copy code', 'aria-label': `Copy code for ${displayName(entry)}` }, '------');
    const timer = el('span', { class: 'timer' });
    const extra = el('span', { class: 'row-actions' });
    codeNode.addEventListener('click', async () => {
      const code = codeNode.dataset.code;
      if (!code) return;
      await navigator.clipboard.writeText(code);
      codeNode.classList.add('copied');
      setTimeout(() => codeNode.classList.remove('copied'), 800);
      log.info('copied code', { entry: entry.id });
    });
    const row = el(
      'div',
      { class: 'code-row', dataset: { entryId: entry.id } },
      el('div', { class: 'who' }, el('strong', {}, entry.issuer || entry.account), entry.issuer && entry.account ? el('span', { class: 'muted' }, entry.account) : null),
      codeNode,
      timer,
      extra,
    );
    container.append(row);
    return { entry, codeNode, timer, extra, lastCounter: null };
  });

  let stopped = false;
  const tick = async () => {
    for (const r of rows) {
      try {
        const { code, counter, remainingSeconds } = await totp(decoded.get(r.entry.id), r.entry);
        r.timer.textContent = `${remainingSeconds}s`;
        r.timer.classList.toggle('low', remainingSeconds <= 5);
        if (counter !== r.lastCounter) {
          r.lastCounter = counter;
          r.codeNode.dataset.code = code;
          r.codeNode.textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
          if (actions) r.extra.replaceChildren(...[actions(r.entry, code)].flat().filter(Boolean));
        }
      } catch (err) {
        r.codeNode.textContent = 'error';
        log.error('code generation failed', { entry: r.entry.id, error: err.message });
      }
    }
    if (!stopped) setTimeout(tick, 1000 - (Date.now() % 1000) + 5);
  };
  tick();
  return () => {
    stopped = true;
  };
}
