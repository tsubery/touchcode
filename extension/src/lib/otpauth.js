// otpauth:// URI parsing and entry construction.
import { assert, assertString } from './assert.js';
import { base32Decode, base32Encode } from './base32.js';
import { validateTotpParams } from './totp.js';
import { normalizeDomain } from './domain.js';
import { randomBytes, toBase64Url } from './bytes.js';

export function normalizeSecret(secretBase32) {
  assertString(secretBase32, 'secret', { max: 1024 });
  const bytes = base32Decode(secretBase32); // throws on bad input
  assert(bytes.length >= 10, 'secret is shorter than 80 bits; check that it was copied completely', { length: bytes.length });
  assert(bytes.length <= 128, 'secret is unexpectedly long', { length: bytes.length });
  return base32Encode(bytes);
}

export function parseOtpauthUri(uri) {
  assertString(uri, 'otpauth URI', { max: 4096 });
  let url;
  try {
    url = new URL(uri.trim());
  } catch {
    assert(false, 'not a valid URI');
  }
  assert(url.protocol === 'otpauth:', 'URI must start with otpauth://');
  // new URL('otpauth://totp/...') puts "totp" in host for most engines; be tolerant.
  const type = (url.host || url.pathname.replace(/^\/\//, '').split('/')[0]).toLowerCase();
  assert(type === 'totp', 'only TOTP (time-based) codes are supported, not HOTP', { type });

  const rawPath = url.host ? url.pathname : url.pathname.replace(/^\/\/[^/]*/, '');
  const label = decodeURIComponent(rawPath.replace(/^\//, ''));
  const params = url.searchParams;
  let [labelIssuer, account] = label.includes(':') ? label.split(/:(.*)/s) : ['', label];
  labelIssuer = labelIssuer.trim();
  account = (account ?? '').trim();
  const issuer = (params.get('issuer') ?? labelIssuer).trim();

  const secret = params.get('secret');
  assert(secret, 'URI has no secret parameter');

  return {
    issuer,
    account,
    secret: normalizeSecret(secret),
    algorithm: (params.get('algorithm') ?? 'SHA1').toUpperCase().replace('-', ''),
    digits: Number(params.get('digits') ?? 6),
    period: Number(params.get('period') ?? 30),
  };
}

export function newEntry({ issuer, account, secret, algorithm = 'SHA1', digits = 6, period = 30, domains = [], autofill = true }, now = new Date()) {
  assertString(issuer ?? '', 'issuer', { min: 0, max: 200 });
  assertString(account ?? '', 'account', { min: 0, max: 200 });
  assert((issuer ?? '').length + (account ?? '').length > 0, 'an entry needs an issuer or an account name');
  validateTotpParams({ algorithm, digits, period });
  const normalizedDomains = [...new Set(domains.map(normalizeDomain))];
  const ts = now.toISOString();
  return {
    id: toBase64Url(randomBytes(12)),
    issuer: issuer ?? '',
    account: account ?? '',
    secret: normalizeSecret(secret),
    algorithm,
    digits,
    period,
    domains: normalizedDomains,
    ...(autofill ? {} : { autofill_off: normalizedDomains }),
    created_at: ts,
    updated_at: ts,
  };
}

export function validateEntry(entry) {
  assert(entry && typeof entry === 'object', 'entry must be an object');
  assertString(entry.id, 'entry.id', { max: 64, pattern: /^[A-Za-z0-9_-]+$/ });
  if (entry.deleted) {
    assertString(entry.updated_at, 'entry.updated_at');
    return;
  }
  validateTotpParams(entry);
  normalizeSecret(entry.secret);
  assert(Array.isArray(entry.domains), 'entry.domains must be an array', { id: entry.id });
  assert(entry.domains.every((d) => normalizeDomain(d) === d), 'entry.domains must contain normalized hostnames', { id: entry.id });
  assert(entry.autofill_off === undefined || (Array.isArray(entry.autofill_off) && entry.autofill_off.every((d) => entry.domains.includes(d))), 'entry.autofill_off must contain only bound hostnames', { id: entry.id });
}

export function displayName(entry) {
  if (entry.issuer && entry.account) return `${entry.issuer} (${entry.account})`;
  return entry.issuer || entry.account;
}
