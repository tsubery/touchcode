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
  let url;
  try {
    url = new URL(value);
  } catch {
    assert(false, 'not a valid domain');
  }
  assert(url.protocol === 'https:' && !url.username && !url.password, 'Enter a hostname or an HTTPS URL without credentials.');
  const host = url.hostname.replace(/\.$/, '');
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

// Each hostname needs its own binding, including login and www subdomains.
export function hostnameMatches(hostname, domain) {
  if (typeof hostname !== 'string' || typeof domain !== 'string') return false;
  return hostname.toLowerCase().replace(/\.$/, '') === domain.toLowerCase();
}

export function entryMatchesHostname(entry, hostname) {
  return Array.isArray(entry.domains) && entry.domains.some((d) => hostnameMatches(hostname, d));
}

// A suggestion is never a fill permission. Offer each account once, using
// its most specific configured parent for the autofill preference.
export function subdomainChoices(entries, hostname) {
  const live = entries.filter((e) => !e.deleted);
  if (live.some((e) => entryMatchesHostname(e, hostname))) return [];
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (!host.split('.').every((label) => LABEL.test(label))) return [];
  const choices = [];
  for (const entry of live) {
    const parent = entry.domains.filter((d) => host.endsWith('.' + d)).sort((a, b) => b.length - a.length)[0];
    if (!parent) continue;
    const { id, issuer, account } = entry;
    choices.push({ id, issuer, account, parent, hostname: host, autofill: !!autofillDomain(entry, parent) });
  }
  return choices;
}

// The exact binding may allow manual fill only.
export function autofillDomain(entry, hostname) {
  const domain = entry.domains.find((d) => hostnameMatches(hostname, d));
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

// Both manual and automatic fill require an HTTPS page.
export function eligibleTabHostname(url) {
  if (typeof url !== 'string') return null;
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  return u.protocol === 'https:' ? u.hostname : null;
}
