// Domain binding: a code is only offered for autofill on the domains its entry
// is bound to. This is what makes the extension phishing-resistant.
import { assert } from './assert.js';

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// Accepts "github.com", "https://github.com/login", " GitHub.com. ".
// Returns a lowercase ASCII (punycode) hostname, or throws.
export function normalizeDomain(input) {
  assert(typeof input === 'string', 'domain must be a string');
  let value = input.trim().toLowerCase();
  assert(value.length > 0, 'domain is empty');
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(value)) value = `https://${value}`;
  let host;
  try {
    host = new URL(value).hostname;
  } catch {
    assert(false, 'not a valid domain', { input: input.slice(0, 100) });
  }
  host = host.replace(/\.$/, '');
  const labels = host.split('.');
  assert(labels.length >= 2, 'domain must have at least two labels (e.g. example.com)', { host });
  assert(labels.every((l) => LABEL.test(l)), 'domain has an invalid label', { host });
  assert(!/^\d+$/.test(labels[labels.length - 1]), 'IP addresses are not allowed as bound domains', { host });
  return host;
}

// A guess for imports whose source has no domains (LastPass Authenticator):
// "GitHub" -> "github.com", "Bank of America" -> "bankofamerica.com", and a
// name that is already a domain stays. Only ever shown prefilled for review,
// since a wrong guess offers Fill on someone else's site. '' when no guess.
export function suggestDomain(name) {
  // Dropping letters like "ü" would guess a different, possibly real, site.
  if (/[^\x00-\x7f]/.test(String(name ?? ''))) return '';
  const compact = String(name ?? '').toLowerCase().replace(/\s+/g, '').replace(/[^a-z0-9.-]/g, '').replace(/^\.+|\.+$/g, '');
  if (!compact) return '';
  const labels = (compact.includes('.') ? compact : `${compact}.com`).split('.');
  return labels.length >= 2 && labels.every((l) => LABEL.test(l)) ? labels.join('.') : '';
}

// True when `hostname` is the bound domain or one of its subdomains.
// "login.github.com" matches "github.com"; "evilgithub.com" does not.
export function hostnameMatches(hostname, domain) {
  if (typeof hostname !== 'string' || typeof domain !== 'string') return false;
  const h = hostname.toLowerCase().replace(/\.$/, '');
  const d = domain.toLowerCase();
  return h === d || h.endsWith(`.${d}`);
}

export function entryMatchesHostname(entry, hostname) {
  return Array.isArray(entry.domains) && entry.domains.some((d) => hostnameMatches(hostname, d));
}

// The bound domain through which this entry may be filled on hostname without a
// click, or null. The most specific domain decides, so login.example.com can
// differ from example.com. entry.autofill_off lists the domains with it off.
export function autofillDomain(entry, hostname) {
  const [domain] = entry.domains.filter((d) => hostnameMatches(hostname, d)).sort((a, b) => b.length - a.length);
  return domain && !entry.autofill_off?.includes(domain) ? domain : null;
}

// A select for openEnvelope: the live entries for hostname, or every entry
// when none matches, so a site without a code still needs only one touch to
// list the rest.
export function selectForSite(hostname) {
  return (entries) => {
    const matches = entries.filter((e) => !e.deleted && entryMatchesHostname(e, hostname));
    return matches.length ? matches : entries;
  };
}

// Only https pages are eligible for autofill (plus http://localhost for testing).
export function eligibleTabHostname(url) {
  if (typeof url !== 'string') return null;
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol === 'https:') return u.hostname;
  if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) return u.hostname;
  return null;
}
