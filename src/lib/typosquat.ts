import type { DomainInfo } from './types'

export const TRUSTED_DOMAINS = [
  'github.com', 'gitlab.com', 'bitbucket.org',
  'microsoft.com', 'google.com', 'apple.com', 'amazon.com', 'meta.com', 'facebook.com', 'youtube.com',
  'mozilla.org', 'wikipedia.org', 'python.org', 'nodejs.org', 'docker.com', 'npmjs.com',
  'ubuntu.com', 'debian.org', 'archlinux.org', 'kernel.org', 'apache.org', 'gnu.org',
  'cloudflare.com', 'digitalocean.com', 'heroku.com', 'vercel.com', 'netlify.com',
  'jetbrains.com', 'visualstudio.com', 'code.visualstudio.com', 'oracle.com', 'ibm.com', 'intel.com', 'nvidia.com', 'amd.com',
  'paypal.com', 'stripe.com', 'dropbox.com', 'slack.com', 'zoom.us', 'spotify.com', 'netflix.com',
  'laravel.com', 'wordpress.org', 'php.net', 'rust-lang.org', 'golang.org', 'rustup.rs',
  'sourceforge.net', 'chromium.org', 'android.com', 'java.com', 'adobe.com', 'steam.com', 'epicgames.com',
  'openai.com', 'anthropic.com', 'huggingface.co',
]

const SECOND_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'com.br', 'com.cn', 'com.tw',
  'co.jp', 'or.jp', 'ac.jp', 'co.kr', 'co.in', 'com.sg', 'com.hk', 'co.za', 'com.mx', 'com.ar', 'com.pl',
])

/**
 * Shared-hosting platform domains: anyone can publish under these, so the
 * platform name itself (vercel, github, gitlab…) must never be treated as a
 * typosquat of an unrelated brand, and must never be "trusted" either —
 * trust depends on the exact subdomain the user publishes under.
 */
export const SHARED_HOSTING_DOMAINS = new Set([
  'vercel.app', 'netlify.app', 'github.io', 'gitlab.io', 'pages.dev', 'web.app',
  'firebaseapp.com', 'herokuapp.com', 'workers.dev', 'deno.dev', 'fly.dev',
  'onrender.com', 'railway.app', 'supabase.co', 'replit.dev', 'glitch.me',
  'streamlit.app', 'github.dev', 'gitbook.io', 'notion.site', 'surge.sh',
])

/** Known official alternate domains for trusted brands (exact brand SLD, different ending, still legit). */
const OFFICIAL_ALT_DOMAINS = new Set([
  'docker.io', 'google.org', 'meta.ai', 'zoom.com', 'mozilla.com', 'wikipedia.com',
])

/** Country-code / regional endings where using a brand name is normally the brand's own local presence. */
const REGIONAL_TLDS = new Set([
  'de', 'fr', 'it', 'es', 'pt', 'nl', 'be', 'se', 'no', 'dk', 'fi', 'at', 'ch', 'ie', 'pl', 'cz', 'gr', 'tr',
  'ca', 'us', 'au', 'nz', 'jp', 'kr', 'cn', 'tw', 'hk', 'sg', 'in', 'za', 'mx', 'ar', 'br', 'cl', 'pe', 'co', 'uy',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'com.br', 'com.cn', 'com.tw',
  'co.jp', 'or.jp', 'ac.jp', 'co.kr', 'co.in', 'com.sg', 'com.hk', 'co.za', 'com.mx', 'com.ar', 'com.pl',
])

/** Lure words that, combined with a brand token in a hyphenated domain, signal impersonation. */
const SUSPICIOUS_EMBED_WORDS = new Set([
  'secure', 'login', 'verify', 'verified', 'account', 'support', 'update', 'updates',
  'download', 'free', 'official', 'wallet', 'center', 'centre', 'mail', 'signin', 'auth',
])

/** Brand SLD of a trusted domain string (handles entries like code.visualstudio.com → visualstudio). */
function trustedSldOf(trusted: string): string {
  return registrableDomain(trusted).sld
}

export function levenshtein(a: string, b: string): number {
  const m = a.length
  const n = b.length
  if (m === 0) return n
  if (n === 0) return m
  let prev = Array.from({ length: n + 1 }, (_, j) => j)
  let curr = new Array<number>(n + 1)
  for (let i = 1; i <= m; i++) {
    curr[0] = i
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
    }
    ;[prev, curr] = [curr, prev]
  }
  return prev[n]
}

/** Map look-alike characters (0→o, 1/l/|→l, rn→m…) so homoglyph-flavoured typosquats still match. */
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

export function isIPv4(host: string): boolean {
  const parts = host.split('.')
  return parts.length === 4 && parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255)
}

export function isIPHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '')
  return isIPv4(h) || h.includes(':') || /^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)
}

export function registrableDomain(hostname: string): { registrable: string; subdomain: string; sld: string; tld: string } {
  const labels = hostname.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean)
  if (labels.length <= 2) {
    return { registrable: labels.join('.'), subdomain: '', sld: labels[0] ?? '', tld: labels[1] ?? '' }
  }
  const lastTwo = labels.slice(-2).join('.')
  if (SECOND_LEVEL_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return {
      registrable: labels.slice(-3).join('.'),
      subdomain: labels.slice(0, -3).join('.'),
      sld: labels[labels.length - 3],
      tld: lastTwo,
    }
  }
  return {
    registrable: labels.slice(-2).join('.'),
    subdomain: labels.slice(0, -2).join('.'),
    sld: labels[labels.length - 2],
    tld: labels[labels.length - 1],
  }
}

export function analyzeHostname(hostnameRaw: string): DomainInfo {
  const hostname = hostnameRaw.toLowerCase().replace(/\.$/, '')
  const labels = hostname.split('.').filter(Boolean)
  const { registrable, subdomain, sld, tld } = registrableDomain(hostname)
  const punycodeLabels = labels.filter((l) => l.startsWith('xn--'))
  const isIP = isIPHost(hostname)
  const isTrustedExact = !isIP && TRUSTED_DOMAINS.includes(registrable)
  const isSharedHosting = !isIP && SHARED_HOSTING_DOMAINS.has(registrable)

  // Subdomain impersonation: github.com.evil.io — trusted name appears as subdomain of a stranger domain.
  let isSubdomainImpersonation = false
  let impersonatedBrand: string | undefined
  if (!isTrustedExact && !isIP) {
    for (const trusted of TRUSTED_DOMAINS) {
      const brand = trustedSldOf(trusted)
      if (subdomain.split('.').includes(brand) && registrable !== trusted) {
        // e.g. login.microsoft.evil.com / github.com.attacker.net (label-wise)
        isSubdomainImpersonation = true
        impersonatedBrand = trusted
        break
      }
      // concatenated form: github-com.evil.io, microsoftonline.evil…
      if (subdomain.replace(/-/g, '').includes(brand.replace(/-/g, '')) && subdomain.length > 0 && registrable !== trusted && labels.length > 2) {
        // only flag when a subdomain label closely contains the brand and registrable differs
        const subLabels = subdomain.split('.')
        if (subLabels.some((l) => l.replace(/-/g, '') === brand || l.replace(/-/g, '').startsWith(brand))) {
          isSubdomainImpersonation = true
          impersonatedBrand = trusted
          break
        }
      }
    }
    // classic: hostname literally contains "<trusted>" as prefix labels before real domain
    for (const trusted of TRUSTED_DOMAINS) {
      if (hostname.startsWith(trusted + '.') && registrable !== trusted) {
        isSubdomainImpersonation = true
        impersonatedBrand = trusted
        break
      }
    }
  }

  // Typosquat detection: Levenshtein 1–2 on SLD, or exact match after confusable normalization.
  // Precision rules learned from false positives:
  //  - distance 2 only counts when the ending (TLD) also matches the real brand's ending
  //    (prevents coincidental matches like vercel.app vs kernel.org);
  //  - shared-hosting platform domains are never typosquat-flagged for the platform name;
  //  - confusable-normalised exact matches (micros0ft) flag on any ending.
  let typosquat: DomainInfo['typosquat']
  if (!isIP && !isTrustedExact && !isSharedHosting && sld.length >= 4) {
    const normalizedSld = normalizeConfusables(sld)
    let best: { target: string; targetDomain: string; distance: number; viaConfusable: boolean; effective: number } | null = null
    for (const trusted of TRUSTED_DOMAINS) {
      const trustedSld = trustedSldOf(trusted)
      const targetDomain = registrableDomain(trusted).registrable
      const trustedTld = targetDomain.slice(trustedSld.length + 1)
      if (trustedSld.length < 4) continue
      const dist = levenshtein(sld, trustedSld)
      const viaConfusable = normalizedSld === trustedSld && sld !== trustedSld
      let effective: number
      let outDist: number
      if (viaConfusable) {
        effective = 0
        outDist = Math.max(1, dist)
      } else {
        if (dist === 0) continue
        const threshold = trustedSld.length <= 5 ? 1 : 2
        if (dist > threshold) continue
        if (dist === 2 && tld !== trustedTld) continue
        effective = dist
        outDist = dist
      }
      if (!best || effective < best.effective || (effective === best.effective && outDist < best.distance)) {
        best = { target: trustedSld, targetDomain, distance: outDist, viaConfusable, effective }
      }
    }
    if (best) typosquat = { target: best.target, targetDomain: best.targetDomain, distance: best.distance, viaConfusable: best.viaConfusable }
  }

  // TLD swap: exact trusted-brand name with the wrong ending (google.cm, microsoft.net, github.xyz).
  let tldSwap: DomainInfo['tldSwap']
  if (!isIP && !isTrustedExact && !isSharedHosting && !OFFICIAL_ALT_DOMAINS.has(registrable) && !REGIONAL_TLDS.has(tld) && sld.length >= 3) {
    for (const trusted of TRUSTED_DOMAINS) {
      if (trustedSldOf(trusted) === sld) {
        tldSwap = { targetDomain: registrableDomain(trusted).registrable }
        break
      }
    }
  }

  // Brand embedding: trusted brand token + lure word in a hyphenated SLD (secure-paypal.com).
  let brandEmbedding: DomainInfo['brandEmbedding']
  if (!isIP && !isTrustedExact && !isSharedHosting && sld.includes('-')) {
    const tokens = sld.split('-').filter(Boolean)
    if (tokens.some((tok) => SUSPICIOUS_EMBED_WORDS.has(tok))) {
      for (const trusted of TRUSTED_DOMAINS) {
        const brand = trustedSldOf(trusted)
        if (brand.length >= 4 && tokens.includes(brand)) {
          brandEmbedding = { brand, targetDomain: registrableDomain(trusted).registrable }
          break
        }
      }
    }
  }

  return {
    hostname,
    registrableDomain: registrable,
    subdomain,
    sld,
    tld,
    labels,
    isIP,
    isPunycode: punycodeLabels.length > 0,
    punycodeLabels,
    isTrustedExact,
    trustedMatch: isTrustedExact ? registrable : undefined,
    typosquat,
    isSharedHosting,
    sharedHostingPlatform: isSharedHosting ? registrable : undefined,
    tldSwap,
    brandEmbedding,
    isSubdomainImpersonation,
    impersonatedBrand,
    depth: labels.length,
  }
}

export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'rb.gy', 'shorturl.at', 'is.gd', 's.id', 'cutt.ly', 'rebrand.ly',
])
