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
