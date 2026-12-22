// Autofill. `fillOtpInPage` is serialized and run inside the page by
// scripting.executeScript, so it must be self-contained (no imports, no closures).
import { assert } from './assert.js';
import { ext } from './ext.js';
import { createLogger } from './log.js';

const log = createLogger('fill');

// auto: nobody pointed at a field, so fill only an empty one that is clearly for
// a one-time code, and none at all when several could be it.
export function fillOtpInPage(code, allowedDomains, auto = false) {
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
  // As separate words, so that "smsCode" and "sms_code" both contain "code".
  const describe = (el) =>
    [el.name, el.id, el.placeholder, el.getAttribute('aria-label') || '', el.className].join(' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ');
  const otherCode = (el) => /zip|postal|post.?code|promo|coupon|voucher|discount|gift|referral|invit|country|area.?code|dial.?code|captcha|search|recovery|backup/i.test(describe(el));
  const looksLikeOtp = (el) =>
    el.autocomplete === 'one-time-code' ||
    (/otp|totp|2 ?fa|mfa|one.?time|verification|auth.?code|security.?code|pass.?code|token|\bcode\b/i.test(describe(el)) && !otherCode(el));

  const setValue = (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  // Split inputs: one box per digit.
  const single = inputs.filter((el) => el.maxLength === 1);
  if (single.length === code.length && !(auto && single.some((el) => el.value))) {
    single.forEach((el, i) => setValue(el, code[i]));
    return { filled: true, how: 'split-digits', host };
  }
  const active = document.activeElement;
  const automatic = () => {
    const empty = inputs.filter((el) => !el.value && !(el.maxLength >= 0 && el.maxLength < code.length));
    const marked = empty.filter((el) => el.autocomplete === 'one-time-code');
    const candidates = marked.length ? marked : empty.filter(looksLikeOtp);
    return candidates.length === 1 ? candidates[0] : null;
  };
  const byHand = () =>
    (active instanceof HTMLInputElement && inputs.includes(active) && active) ||
    inputs.find((el) => el.autocomplete === 'one-time-code') ||
    inputs.find(looksLikeOtp) ||
    (inputs.length === 1 ? inputs[0] : null);
  const target = auto ? automatic() : byHand();
  if (!target) return { filled: false, reason: 'no_field', host };
  setValue(target, code);
  return { filled: true, how: target === active ? 'focused' : 'heuristic', host };
}

export async function fillInTab(tabId, code, domains, { auto = false } = {}) {
  assert(Number.isInteger(tabId), 'tabId required');
  assert(/^\d{6,8}$/.test(code), 'code must be 6-8 digits');
  assert(Array.isArray(domains) && domains.length > 0, 'entry has no bound domains');
  log.info('filling code into tab', { tabId, domains, auto });
  const results = await ext().scripting.executeScript({ target: { tabId, allFrames: false }, func: fillOtpInPage, args: [code, domains, auto] });
  const result = results?.[0]?.result;
  log.info('fill result', result);
  assert(result, 'the page did not return a fill result');
  return result;
}
