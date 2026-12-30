// Autofill. `fillOtpInPage` is serialized and run inside the page by
// scripting.executeScript, so it must be self-contained (no imports, no closures).
import { assert } from './assert.js';
import { hostnameMatches } from './domain.js';
import { ext } from './ext.js';
import { createLogger } from './log.js';

const log = createLogger('fill');

// auto: nobody pointed at a field, so fill only an empty one that is clearly for
// a one-time code, and none at all when several could be it.
export function fillOtpInPage(code, domain, expectedOrigin, auto = false) {
  // A tab can navigate while the user touches the key or chooses a code.
  const host = location.hostname.toLowerCase().replace(/\.$/, '');
  if (location.protocol !== 'https:' || location.origin !== expectedOrigin || host !== domain) {
    return { filled: false, reason: 'domain_mismatch', host };
  }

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

  // Prefer an explicit OTP field over incidental single-character boxes.
  // Keep the usual unlabeled split layout only for one contiguous group.
  const single = inputs.filter((el) => el.maxLength === 1);
  const start = inputs.indexOf(single[0]);
  const splitGroup = single.length === code.length && single.every((el, i) =>
    el.form === single[0].form && el.parentElement === single[0].parentElement &&
    inputs[start + i] === el && !otherCode(el));
  const marked = inputs.filter((el) => el.autocomplete === 'one-time-code' && el.maxLength !== 1);
  if (splitGroup && !marked.length && !(auto && single.some((el) => el.value))) {
    single.forEach((el, i) => setValue(el, code[i]));
    return { filled: true, how: 'split-digits', host };
  }
  const active = document.activeElement;
  const fullLength = inputs.filter((el) => el.maxLength < 0 || el.maxLength >= code.length);
  const automatic = () => {
    const empty = fullLength.filter((el) => !el.value);
    const candidates = marked.length ? marked.filter((el) => empty.includes(el)) : empty.filter(looksLikeOtp);
    return candidates.length === 1 ? candidates[0] : null;
  };
  const byHand = () =>
    (active instanceof HTMLInputElement && fullLength.includes(active) && active) ||
    fullLength.find((el) => el.autocomplete === 'one-time-code') ||
    fullLength.find(looksLikeOtp) ||
    (inputs.length === 1 ? fullLength[0] : null);
  const target = auto ? automatic() : byHand();
  if (!target) return { filled: false, reason: 'no_field', host };
  setValue(target, code);
  return { filled: true, how: target === active ? 'focused' : 'heuristic', host };
}

export async function fillInTab(tab, code, domains, { auto = false } = {}) {
  const { id: tabId, url } = tab;
  assert(Number.isInteger(tabId), 'tabId required');
  assert(/^\d{6,8}$/.test(code), 'code must be 6-8 digits');
  const target = new URL(url);
  const domain = domains.find((d) => hostnameMatches(target.hostname, d));
  assert(target.protocol === 'https:' && domain, 'This code is not bound to the original HTTPS page.');
  log.info('filling code into tab', { tabId, domain, auto });
  const results = await ext().scripting.executeScript({ target: { tabId, allFrames: false }, func: fillOtpInPage, args: [code, domain, target.origin, auto] });
  const result = results?.[0]?.result;
  log.info('fill result', result);
  assert(result, 'the page did not return a fill result');
  return result;
}
