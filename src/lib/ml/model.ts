/**
 * GateKeep-URL-Net — on-device inference + explanation.
 *
 * Loads the weights exported by ml/train.py (src/lib/ml/url_model.json) and
 * computes, entirely in the browser:
 *   p(malicious) = sigmoid(intercept + Σ coef_i · (x_i − mean_i)/scale_i)
 * plus the exact per-feature contribution of each term (they sum to the
 * logit), so the UI can show *why* the model said what it said.
 *
 * Inference cost: 36 multiply-adds — sub-millisecond, no network.
 */

import modelJson from './url_model.json'
import { extractFeatures, FEATURE_NAMES, type FeatureVector } from './features'

export interface ModelFeatureSpec {
  name: string
  mean: number
  scale: number
  coef: number
}

export interface UrlModelMeta {
  name: string
  version: string
  kind: string
  trainedAt: string
  features: ModelFeatureSpec[]
  intercept: number
  dataset: {
    name: string
    repo: string
    license: string
    rows: number
    classes: { benign: number; malicious: number }
    sources: { malicious: string; benign: string }
  }
  split: { method: string; trainRows: number; testRows: number }
  metrics: Record<string, unknown>
  inference: string
}

export const MODEL = modelJson as unknown as UrlModelMeta

export type MlBand = 'benign' | 'likely-benign' | 'uncertain' | 'likely-malicious' | 'malicious'

export interface MlContribution {
  feature: string
  label: string
  value: number
  /** Contribution to the logit: coef · z. Positive ⇒ pushes toward malicious. */
  contribution: number
}

export interface MlModelInfo {
  name: string
  version: string
  trainedAt: string
  featureCount: number
  datasetRows: number
  testAuc: number | null
  oodAuc: number | null
}

export interface UrlMlAssessment {
  maliciousProbability: number
  band: MlBand
  logit: number
  intercept: number
  /** Top |contribution| first — what actually moved the score. */
  contributions: MlContribution[]
  model: MlModelInfo
}

/** Human-readable feature names for the UI and the LLM prompt. */
export const FEATURE_LABELS: Record<string, string> = {
  url_len: 'URL length',
  host_len: 'Host length',
  path_len: 'Path length',
  query_len: 'Query-string length',
  sld_len: 'Domain-name length',
  tld_len: 'TLD length',
  n_digits_url: 'Digits in URL',
  n_at_url: '@ signs in URL',
  n_pct_url: '%-encoded characters',
  n_slash_url: 'Slashes in URL',
  n_dots_host: 'Dots in host',
  n_hyphens_host: 'Hyphens in host',
  n_underscores_host: 'Underscores in host',
  n_digits_host: 'Digits in host',
  digit_ratio_host: 'Digit ratio in host',
  entropy_host: 'Host entropy (randomness)',
  entropy_path: 'Path entropy (randomness)',
  host_labels: 'Host label count',
  subdomain_count: 'Subdomain depth',
  path_depth: 'Path depth',
  n_query_params: 'Query parameters',
  is_https: 'HTTPS',
  has_port: 'Non-standard port',
  has_userinfo: 'Userinfo (@) in URL',
  is_ip_host: 'Raw IP host',
  is_shortener: 'URL shortener',
  has_exec_ext: 'Executable extension',
  has_archive_ext: 'Archive extension',
  has_hex_blob: 'Long hex blob in URL',
  has_b64_blob: 'Base64-like blob in URL',
  brand_dist: 'Distance to nearest brand name',
  lure_word_count: 'Social-engineering words',
  brand_dist_confusable: 'Look-alike distance to brand',
  confusable_brand_match: 'Look-alike brand domain',
  brand_in_url_mismatch: 'Brand name on foreign domain',
  risky_tld: 'High-risk TLD',
}

export function sigmoid(z: number): number {
  // Numerically safe logistic — identical to ml/features/train sigmoid.
  return z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z))
}

export function bandFor(p: number): MlBand {
  if (p >= 0.85) return 'malicious'
  if (p >= 0.6) return 'likely-malicious'
  if (p >= 0.4) return 'uncertain'
  if (p >= 0.15) return 'likely-benign'
  return 'benign'
}

function modelInfo(): MlModelInfo {
  const m = (MODEL.metrics ?? {}) as {
    models?: { logistic_regression?: { roc_auc?: number } }
    oodHoldout?: { roc_auc?: number }
  }
  return {
    name: MODEL.name,
    version: MODEL.version,
    trainedAt: MODEL.trainedAt,
    featureCount: MODEL.features.length,
    datasetRows: MODEL.dataset.rows,
    testAuc: m.models?.logistic_regression?.roc_auc ?? null,
    oodAuc: m.oodHoldout?.roc_auc ?? null,
  }
}

/** Run the model on a raw URL string and explain the result. */
export function assessUrl(rawUrl: string): UrlMlAssessment {
  const values = extractFeatures(rawUrl)
  let logit = MODEL.intercept
  const contributions: MlContribution[] = MODEL.features.map((f) => {
    const z = (values[f.name as keyof FeatureVector] - f.mean) / f.scale
    const contribution = f.coef * z
    logit += contribution
    return {
      feature: f.name,
      label: FEATURE_LABELS[f.name] ?? f.name,
      value: values[f.name as keyof FeatureVector],
      contribution,
    }
  })
  contributions.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
  const maliciousProbability = sigmoid(logit)
  return {
    maliciousProbability,
    band: bandFor(maliciousProbability),
    logit,
    intercept: MODEL.intercept,
    /** All features, sorted by |contribution| — consumers slice for display. */
    contributions,
    model: modelInfo(),
  }
}

/** All feature names present in the shipped model (guards vocab/model drift). */
export function modelFeatureNames(): string[] {
  return MODEL.features.map((f) => f.name)
}

export function expectedFeatureNames(): readonly string[] {
  return FEATURE_NAMES
}

/** Convenience for tests/diagnostics: full feature vector for a URL. */
export function featuresFor(rawUrl: string): FeatureVector {
  return extractFeatures(rawUrl)
}
