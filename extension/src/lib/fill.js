// Autofill. `fillOtpInPage` is serialized and run inside the page by
// scripting.executeScript, so it must be self-contained (no imports, no closures).
import { assert } from './assert.js';
import { ext } from './ext.js';
import { createLogger } from './log.js';

const log = createLogger('fill');

export function fillOtpInPage(code, allowedDomains) {
  const host = location.hostname.toLowerCase();
  const allowed = allowedDomains.some((d) => host === d || host.endsWith('.' + d));
  if (!allowed) return { filled: false, reason: 'domain_mismatch', host };

  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && !el.disabled && !el.readOnly;
  };
  const inputs = Array.from(document.querySelectorAll('input')).filter(
    (el) => ['text', 'tel', 'number', 'password', ''].includes((el.getAttribute('type') || '').toLowerCase()) && visible(el),
  );
  const looksLikeOtp = (el) =>
    el.autocomplete === 'one-time-code' ||
    /otp|totp|2fa|mfa|one.?time|verification|auth.?code|security.?code|token|\bcode\b/i.test(
      [el.name, el.id, el.placeholder, el.getAttribute('aria-label') || '', el.className].join(' '),
    );

  const setValue = (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  // Split inputs: one box per digit.
  const single = inputs.filter((el) => el.maxLength === 1);
  if (single.length === code.length) {
    single.forEach((el, i) => setValue(el, code[i]));
    return { filled: true, how: 'split-digits', host };
  }
  const active = document.activeElement;
  const target =
    (active instanceof HTMLInputElement && inputs.includes(active) && active) ||
    inputs.find((el) => el.autocomplete === 'one-time-code') ||
    inputs.find(looksLikeOtp) ||
    (inputs.length === 1 ? inputs[0] : null);
  if (!target) return { filled: false, reason: 'no_field', host };
  setValue(target, code);
  return { filled: true, how: target === active ? 'focused' : 'heuristic', host };
}

export async function fillInTab(tabId, code, domains) {
  assert(Number.isInteger(tabId), 'tabId required');
  assert(/^\d{6,8}$/.test(code), 'code must be 6-8 digits');
  assert(Array.isArray(domains) && domains.length > 0, 'entry has no bound domains');
  log.info('filling code into tab', { tabId, domains });
  const results = await ext().scripting.executeScript({ target: { tabId, allFrames: false }, func: fillOtpInPage, args: [code, domains] });
  const result = results?.[0]?.result;
  log.info('fill result', result);
  assert(result, 'the page did not return a fill result');
  return result;
}
