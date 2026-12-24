/**
 * GateKeep URL threat model — TypeScript feature extractor.
 *
 * Line-for-line port of ml/features.py (the training-time source of truth).
 * src/lib/ml/ml.test.ts asserts both implementations produce identical
 * feature vectors and identical malicious probabilities for every URL in
 * ml/fixtures/, so the two can never silently drift apart.
 *
 * Pure string analysis — nothing here fetches, resolves, or contacts the URL.
 */

import vocabJson from './vocab.json'

export interface Vocab {
  version: number
  brands: string[]
  lureWords: string[]
  riskyExts: string[]
  archiveExts: string[]
  shorteners: string[]
  riskyTlds: string[]
}

export const VOCAB = vocabJson as Vocab

/** Fixed feature order — identical to FEATURE_NAMES in ml/features.py. */
export const FEATURE_NAMES = [
  'url_len', 'host_len', 'path_len', 'query_len', 'sld_len', 'tld_len',
  'n_digits_url', 'n_at_url', 'n_pct_url', 'n_slash_url',
  'n_dots_host', 'n_hyphens_host', 'n_underscores_host', 'n_digits_host',
  'digit_ratio_host', 'entropy_host', 'entropy_path',
  'host_labels', 'subdomain_count', 'path_depth', 'n_query_params',
  'is_https', 'has_port', 'has_userinfo', 'is_ip_host', 'is_shortener',
  'has_exec_ext', 'has_archive_ext', 'has_hex_blob', 'has_b64_blob',
  'brand_dist', 'lure_word_count',
  'brand_dist_confusable', 'confusable_brand_match', 'brand_in_url_mismatch',
  'risky_tld',
] as const

export type FeatureName = (typeof FEATURE_NAMES)[number]
export type FeatureVector = Record<FeatureName, number>

const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//
const TOKEN_SPLIT_RE = /[^0-9A-Za-z+/=]+/
const B64_RE = /^[A-Za-z0-9+/=]+$/
const HEX_BLOB_RE = /[0-9a-fA-F]{16,}/
const EMPTY_AUTHORITY_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/\//

export function stripScheme(s: string): string {
  return SCHEME_RE.test(s) ? s.replace(SCHEME_RE, '') : s
}

/** Trim + remove tab/LF/CR anywhere — WHATWG URL does this before parsing,
 *  so both implementations see the same string (identical to ml/features.py). */
export function clean(raw: string): string {
  return raw.trim().replace(/[\t\n\r]/g, '')
}

/** Shannon entropy in bits — identical to ml/features.py::shannon. */
export function shannon(s: string): number {
  if (s.length === 0) return 0
  const counts = new Map<string, number>()
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1)
  let h = 0
  for (const n of counts.values()) {
    const p = n / s.length
    h -= p * Math.log2(p)
  }
  return h
}

/** Standard Levenshtein — identical to ml/features.py and src/lib/typosquat.ts. */
export function levenshtein(a: string, b: string): number {
  if (a === b) return 0
  if (a.length === 0) return b.length
  if (b.length === 0) return a.length
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j)
  let curr = new Array<number>(b.length + 1)
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
    }
    ;[prev, curr] = [curr, prev]
  }
  return prev[b.length]
}

function isIPv4(host: string): boolean {
  const parts = host.split('.')
  if (parts.length !== 4) return false
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return false
    if (Number(p) > 255) return false
  }
  return true
}

export function isIpHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '')
  return isIPv4(h) || h.includes(':') || /^\d+$/.test(h) || /^0x[0-9a-fA-F]+$/.test(h)
}

/** Map look-alike characters (0→o, 1/l/|→l, rn→m…) — identical to
 *  normalizeConfusables() in src/lib/typosquat.ts and ml/features.py. */
export function normalizeConfusables(s: string): string {
  return s
    .toLowerCase()
    .replace(/rn/g, 'm')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/\|/g, 'l')
    .replace(/\$/g, 's')
    .replace(/@/g, 'a')
    .replace(/!/g, 'i')
    .replace(/5/g, 's')
    .replace(/3/g, 'e')
    .replace(/vv/g, 'w')
}

const BRAND_SET = new Set(VOCAB.brands)

interface ParsedUrl {
  scheme: string
  host: string
  port: string
  userinfo: string
  path: string
  query: string
}

/**
 * Parse + validate, mirroring WHATWG URL behaviour AND ml/features.py.
 * Throws on inputs the Python side rejects (empty host, whitespace in host,
 * unbalanced IPv6 brackets, invalid port) so both sides fall back to the
 * same partial feature vector.
 */
function parse(raw: string): ParsedUrl {
  const trimmed = clean(raw)
  const s = SCHEME_RE.test(trimmed) ? trimmed : `https://${trimmed}`
  // Python urlsplit gives an empty host for "scheme:///path"; WHATWG instead
  // skips a slash and invents a host. Fail both sides the same way.
  if (EMPTY_AUTHORITY_RE.test(s)) throw new Error('empty authority')

  let u: URL
  try {
    u = new URL(s)
  } catch {
    throw new Error('invalid url')
  }

  const scheme = u.protocol.replace(/:$/, '').toLowerCase()
  const host = u.hostname.toLowerCase()
  const port = u.port
  const userinfo = u.username !== '' || u.password !== '' ? (u.username || u.password) : ''
  const path = u.pathname || '/' // non-special schemes can have an empty path
  const query = u.search.startsWith('?') ? u.search.slice(1) : u.search

  // Validation parity with ml/features.py::_parse
  if (!host) throw new Error('empty host')
  if (/\s/.test(host)) throw new Error('whitespace in host')
  if (port && (!/^\d+$/.test(port) || Number(port) > 65535)) throw new Error('invalid port')

  return { scheme, host, port, userinfo, path, query }
}

function partialFeatures(stripped: string): FeatureVector {
  const f = Object.fromEntries(FEATURE_NAMES.map((n) => [n, 0])) as FeatureVector
  f.url_len = stripped.length
  f.n_digits_url = [...stripped].filter((c) => c >= '0' && c <= '9').length
  f.n_at_url = (stripped.match(/@/g) ?? []).length
  f.n_pct_url = (stripped.match(/%/g) ?? []).length
  f.n_slash_url = (stripped.match(/\//g) ?? []).length
  return f
}

export function extractFeatures(rawUrl: string): FeatureVector {
  const stripped = stripScheme(clean(rawUrl))
  let p: ParsedUrl
  try {
    p = parse(rawUrl)
  } catch {
    return partialFeatures(stripped)
  }
  const { scheme, host, port, userinfo, path, query } = p

  const labels = host.split('.').filter((l) => l.length > 0)
  const hostLabels = labels.length
  const sld = hostLabels >= 2 ? labels[hostLabels - 2] : (labels[0] ?? '')
  const tld = labels.length > 0 ? labels[labels.length - 1] : ''

  const nDigitsHost = [...host].filter((c) => c >= '0' && c <= '9').length
  const tokens = stripped.split(TOKEN_SPLIT_RE).filter((t) => t.length > 0)

  // lure_word_count: substring hits of social-engineering words in host+path.
  const haystack = (host + path).toLowerCase()
  const lureWordCount = VOCAB.lureWords.filter((w) => haystack.includes(w)).length

  // brand features (see ml/features.py::brand_features)
  let brandDist = 0
  let brandDistConfusable = 0
  let confusableMatch = 0
  if (sld) {
    brandDist = Math.min(...VOCAB.brands.map((b) => levenshtein(sld, b)))
    const norm = normalizeConfusables(sld)
    brandDistConfusable = Math.min(...VOCAB.brands.map((b) => levenshtein(norm, b)))
    confusableMatch = norm !== sld && BRAND_SET.has(norm) && !BRAND_SET.has(sld) ? 1 : 0
  }

  // brand_in_url_mismatch: brand token in host/path but registrable SLD ≠ brand.
  const hayTokens = haystack.split(/[^a-z0-9]+/).filter(Boolean)
  const brandInUrlMismatch = hayTokens.some((t) => BRAND_SET.has(t) && t !== sld) ? 1 : 0

  const riskyTld = VOCAB.riskyTlds.includes(tld) ? 1 : 0

  const lastSegment = path.slice(path.lastIndexOf('/') + 1)
  const ext = lastSegment.includes('.')
    ? lastSegment.slice(lastSegment.lastIndexOf('.') + 1).toLowerCase()
    : ''

  const pathDepth = path.split('/').filter((s) => s.length > 0).length
  const nQueryParams = query ? query.split('&').filter((s) => s.length > 0).length : 0

  return {
    url_len: stripped.length,
    host_len: host.length,
    path_len: path.length,
    query_len: query.length,
    sld_len: sld.length,
    tld_len: tld.length,
    n_digits_url: [...stripped].filter((c) => c >= '0' && c <= '9').length,
    n_at_url: (stripped.match(/@/g) ?? []).length,
    n_pct_url: (stripped.match(/%/g) ?? []).length,
    n_slash_url: (stripped.match(/\//g) ?? []).length,
    n_dots_host: (host.match(/\./g) ?? []).length,
    n_hyphens_host: (host.match(/-/g) ?? []).length,
    n_underscores_host: (host.match(/_/g) ?? []).length,
    n_digits_host: nDigitsHost,
    digit_ratio_host: host.length > 0 ? nDigitsHost / host.length : 0,
    entropy_host: shannon(host),
    entropy_path: shannon(path),
    host_labels: hostLabels,
    subdomain_count: Math.max(0, hostLabels - 2),
    path_depth: pathDepth,
    n_query_params: nQueryParams,
    is_https: scheme === 'https' ? 1 : 0,
    has_port: port ? 1 : 0,
    has_userinfo: userinfo ? 1 : 0,
    is_ip_host: isIpHost(host) ? 1 : 0,
    is_shortener: VOCAB.shorteners.some((s) => host === s || host.endsWith(`.${s}`)) ? 1 : 0,
    has_exec_ext: VOCAB.riskyExts.includes(ext) ? 1 : 0,
    has_archive_ext: VOCAB.archiveExts.includes(ext) ? 1 : 0,
    has_hex_blob: HEX_BLOB_RE.test(stripped) ? 1 : 0,
    has_b64_blob: tokens.some(
      (t) =>
        t.length >= 24 &&
        B64_RE.test(t) &&
        /\d/.test(t) &&
        /[A-Za-z]/.test(t),
    )
      ? 1
      : 0,
    brand_dist: brandDist,
    lure_word_count: lureWordCount,
    brand_dist_confusable: brandDistConfusable,
    confusable_brand_match: confusableMatch,
    brand_in_url_mismatch: brandInUrlMismatch,
    risky_tld: riskyTld,
  }
}
