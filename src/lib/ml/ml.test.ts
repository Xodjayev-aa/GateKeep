import { describe, it, expect } from 'vitest'
import featuresFixture from '../../../ml/fixtures/features.json'
import predictionsFixture from '../../../ml/fixtures/predictions.json'
import { extractFeatures, FEATURE_NAMES } from './features'
import { assessUrl, MODEL, modelFeatureNames, sigmoid } from './model'

const featureCases = featuresFixture.expected as Record<string, Record<string, number>>
const predictionCases = predictionsFixture.expected as Record<string, number>

describe('feature parity (ml/features.py ↔ src/lib/ml/features.ts)', () => {
  it('the shipped model uses exactly the feature list the extractor produces', () => {
    expect(modelFeatureNames()).toEqual([...FEATURE_NAMES])
    expect(MODEL.features.length).toBe(FEATURE_NAMES.length)
  })

  it('matches the Python reference vectors for every fixture URL', () => {
    const urls = Object.keys(featureCases)
    expect(urls.length).toBeGreaterThanOrEqual(15)
    for (const url of urls) {
      const expected = featureCases[url]
      const got = extractFeatures(url)
      for (const name of FEATURE_NAMES) {
        expect.soft(got[name], `${url} :: ${name}`).toBeCloseTo(expected[name], 9)
      }
      expect(Object.keys(got).sort()).toEqual([...FEATURE_NAMES].sort())
    }
  })

  it('falls back to the partial vector for URLs the parser rejects', () => {
    const got = extractFeatures('https://exa mple.com/x')
    expect(got.host_len).toBe(0)
    expect(got.path_len).toBe(0)
    expect(got.url_len).toBe('exa mple.com/x'.length)
    expect(got.n_slash_url).toBe(1)
  })
})

describe('inference parity (sklearn ↔ src/lib/ml/model.ts)', () => {
  it('reproduces the exported sklearn probabilities for every fixture URL', () => {
    const urls = Object.keys(predictionCases)
    expect(urls.length).toBeGreaterThanOrEqual(15)
    for (const url of urls) {
      const got = assessUrl(url).maliciousProbability
      expect.soft(got, url).toBeCloseTo(predictionCases[url], 6)
    }
  })

  it('contributions + intercept sum to the logit, and sigmoid(logit) = p', () => {
    for (const url of ['https://www.micros0ft.com/download/Windows11_Setup_Installer.exe', 'https://en.wikipedia.org/wiki/Phishing']) {
      const a = assessUrl(url)
      const sum = a.contributions.reduce((acc, c) => acc + c.contribution, a.intercept)
      expect(sum).toBeCloseTo(a.logit, 9)
      expect(sigmoid(a.logit)).toBeCloseTo(a.maliciousProbability, 12)
      expect(a.contributions.length).toBe(FEATURE_NAMES.length)
      // sorted by absolute contribution, descending
      for (let i = 1; i < a.contributions.length; i++) {
        expect(Math.abs(a.contributions[i - 1].contribution)).toBeGreaterThanOrEqual(Math.abs(a.contributions[i].contribution))
      }
    }
  })
})

describe('demo behaviour — the model must agree with the rule engine', () => {
  it('Preset 1 (typosquatted fake installer) → malicious band, ≥85%', () => {
    const a = assessUrl('https://www.micros0ft.com/download/Windows11_Setup_Installer.exe')
    expect(a.maliciousProbability).toBeGreaterThanOrEqual(0.85)
    expect(a.band).toBe('malicious')
  })

  it('Preset 3 (verified GitHub release) → benign band, ≤15%', () => {
    const a = assessUrl('https://github.com/microsoft/vscode/releases')
    expect(a.maliciousProbability).toBeLessThanOrEqual(0.15)
    expect(a.band).toBe('benign')
  })

  it('GateKeep own domain stays below any finding threshold', () => {
    const a = assessUrl('https://gatekeep-guard.vercel.app/')
    expect(a.maliciousProbability).toBeLessThan(0.6)
  })

  it('accounts.google.com sign-in is not flagged (dataset-shortcut guard)', () => {
    const a = assessUrl('https://accounts.google.com/signin/challenge/pwd')
    expect(a.maliciousProbability).toBeLessThan(0.6)
  })

  it('real phishing and raw-IP payloads land in the malicious band', () => {
    expect(assessUrl('http://185.220.101.47/setup.exe').band).toBe('malicious')
    expect(assessUrl('https://free-bonus-wallet.xyz/claim').band).toBe('malicious')
    expect(assessUrl('https://secure-paypal.com/login').maliciousProbability).toBeGreaterThanOrEqual(0.6)
  })

  it('well-known benign properties stay low', () => {
    expect(assessUrl('https://en.wikipedia.org/wiki/Phishing').maliciousProbability).toBeLessThan(0.15)
    expect(assessUrl('https://www.amazon.com/gp/help/customer/display.html').maliciousProbability).toBeLessThan(0.15)
    expect(assessUrl('https://www.google.com/search?q=phishing+definition').maliciousProbability).toBeLessThan(0.15)
  })
})
