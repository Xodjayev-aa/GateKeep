import { describe, it, expect } from 'vitest'
import { levenshtein, analyzeHostname, normalizeConfusables, registrableDomain, isIPHost } from './typosquat'

describe('levenshtein', () => {
  it('computes known distances', () => {
    expect(levenshtein('kitten', 'sitting')).toBe(3)
    expect(levenshtein('microsoft', 'micros0ft')).toBe(1)
    expect(levenshtein('github', 'github')).toBe(0)
    expect(levenshtein('', 'abc')).toBe(3)
    expect(levenshtein('google', 'g00gle')).toBe(2)
  })
})

describe('normalizeConfusables', () => {
  it('maps homoglyph digits and digraphs', () => {
    expect(normalizeConfusables('micros0ft')).toBe('microsoft')
    expect(normalizeConfusables('g00gle')).toBe('google')
    expect(normalizeConfusables('rnicrosoft')).toBe('microsoft')
    expect(normalizeConfusables('paypa1')).toBe('paypal')
  })
})

describe('registrableDomain', () => {
  it('splits subdomain from registrable domain', () => {
    expect(registrableDomain('www.github.com')).toEqual({ registrable: 'github.com', subdomain: 'www', sld: 'github', tld: 'com' })
    expect(registrableDomain('login.microsoft.com.evil.io')).toMatchObject({ registrable: 'evil.io', sld: 'evil' })
  })
  it('handles second-level suffixes (co.uk)', () => {
    expect(registrableDomain('www.example.co.uk').registrable).toBe('example.co.uk')
  })
})

describe('analyzeHostname', () => {
  it('recognises exact trusted domains', () => {
    const d = analyzeHostname('github.com')
    expect(d.isTrustedExact).toBe(true)
    expect(d.typosquat).toBeUndefined()
    expect(analyzeHostname('releases.mozilla.org').isTrustedExact).toBe(true)
  })
  it('flags a 1-edit typosquat of microsoft.com', () => {
    const d = analyzeHostname('www.micros0ft.com')
    expect(d.isTrustedExact).toBe(false)
    expect(d.typosquat?.targetDomain).toBe('microsoft.com')
    expect(d.typosquat?.distance).toBeGreaterThanOrEqual(1)
  })
  it('flags confusable homograph via normalization', () => {
    const d = analyzeHostname('g00gle.com')
    expect(d.typosquat?.target).toBe('google')
    expect(d.typosquat?.viaConfusable).toBe(true)
  })
  it('flags githubb / githhb style typosquats', () => {
    expect(analyzeHostname('githubb.com').typosquat?.targetDomain).toBe('github.com')
    expect(analyzeHostname('githb.com').typosquat).toBeTruthy()
  })
  it('detects punycode labels', () => {
    const d = analyzeHostname('xn--microsft-8ya.com')
    expect(d.isPunycode).toBe(true)
    expect(d.punycodeLabels).toContain('xn--microsft-8ya')
  })
  it('detects raw IP hosts', () => {
    expect(isIPHost('185.220.101.47')).toBe(true)
    expect(analyzeHostname('185.220.101.47').isIP).toBe(true)
    expect(analyzeHostname('github.com').isIP).toBe(false)
  })
  it('detects subdomain impersonation (github.com.evil.io)', () => {
    const d = analyzeHostname('github.com.evil.io')
    expect(d.registrableDomain).toBe('evil.io')
    expect(d.isSubdomainImpersonation).toBe(true)
  })
  it('does not flag unrelated indie domains as typosquats', () => {
    expect(analyzeHostname('mycoolindietool.dev').typosquat).toBeUndefined()
    expect(analyzeHostname('example.com').typosquat).toBeUndefined()
  })
})

describe('shared-hosting platforms (vercel.app class of false positives)', () => {
  it('does not typosquat-flag gatekeep-guard.vercel.app as kernel.org', () => {
    const d = analyzeHostname('gatekeep-guard.vercel.app')
    expect(d.isSharedHosting).toBe(true)
    expect(d.sharedHostingPlatform).toBe('vercel.app')
    expect(d.typosquat).toBeUndefined()
    expect(d.tldSwap).toBeUndefined()
  })
  it('treats github.io / gitlab.io as shared platforms, not cross-typosquats', () => {
    expect(analyzeHostname('github.io').isSharedHosting).toBe(true)
    expect(analyzeHostname('github.io').typosquat).toBeUndefined()
    expect(analyzeHostname('user.gitlab.io').isSharedHosting).toBe(true)
    expect(analyzeHostname('user.gitlab.io').typosquat).toBeUndefined()
    expect(analyzeHostname('netlify.app').isSharedHosting).toBe(true)
    expect(analyzeHostname('pages.dev').isSharedHosting).toBe(true)
  })
  it('still flags confusable typosquats on any ending', () => {
    expect(analyzeHostname('g00gle.net').typosquat?.target).toBe('google')
    expect(analyzeHostname('micros0ft.net').typosquat?.targetDomain).toBe('microsoft.com')
  })
  it('does not flag 2-edit coincidences across different endings', () => {
    // vercel(kernel) and github(gitlab) pairs are different-TLD coincidences
    expect(analyzeHostname('vercel.app').typosquat).toBeUndefined()
    expect(analyzeHostname('kernel.org').isTrustedExact).toBe(true)
  })
})

describe('TLD-swap detection (exact brand, wrong ending)', () => {
  it('flags google.cm, microsoft.net, github.xyz against the right brand', () => {
    expect(analyzeHostname('google.cm').tldSwap?.targetDomain).toBe('google.com')
    expect(analyzeHostname('microsoft.net').tldSwap?.targetDomain).toBe('microsoft.com')
    const gh = analyzeHostname('github.xyz')
    expect(gh.tldSwap?.targetDomain).toBe('github.com')
    expect(gh.typosquat).toBeUndefined()
  })
  it('passes official regional and alternate domains', () => {
    for (const d of ['google.de', 'google.co.uk', 'microsoft.de', 'docker.io', 'google.org', 'meta.ai', 'zoom.com', 'mozilla.com']) {
      expect(analyzeHostname(d).tldSwap, d).toBeUndefined()
      expect(analyzeHostname(d).typosquat, d).toBeUndefined()
    }
  })
})

describe('brand embedding detection', () => {
  it('flags secure-paypal style lure domains', () => {
    expect(analyzeHostname('secure-paypal.com').brandEmbedding?.brand).toBe('paypal')
    expect(analyzeHostname('paypal-secure.com').brandEmbedding?.brand).toBe('paypal')
  })
  it('does not flag legitimate brand-adjacent domains', () => {
    expect(analyzeHostname('google-cloud.com').brandEmbedding).toBeUndefined()
    expect(analyzeHostname('microsoftonline.com').brandEmbedding).toBeUndefined()
    expect(analyzeHostname('microsoftonline.com').typosquat).toBeUndefined()
  })
})
