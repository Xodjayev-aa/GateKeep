/**
 * Optional LLM deep analysis (bring-your-own-key).
 *
 * Sends a *structured indicator summary* of a completed GateKeep scan — never
 * the file itself — to an OpenAI-compatible chat-completions endpoint the user
 * configures (OpenAI, OpenRouter, Groq, or a local Ollama). The key lives only
 * in localStorage and goes only to that endpoint, exactly like the existing
 * VirusTotal BYOK flow.
 *
 * This complements (never replaces) the always-on local model: GateKeep-URL-Net
 * runs offline on every scan; the LLM adds natural-language reasoning about
 * payload behaviour on demand.
 */

import type { ScanReport } from './types'

export interface LlmSettings {
  baseUrl: string
  apiKey: string
  model: string
}

const KEY_BASE = 'gatekeep_llm_base'
const KEY_API = 'gatekeep_llm_key'
const KEY_MODEL = 'gatekeep_llm_model'

export const DEFAULT_LLM_SETTINGS: LlmSettings = {
  baseUrl: 'https://api.openai.com/v1',
  apiKey: '',
  model: 'gpt-4o-mini',
}

export function loadLlmSettings(): LlmSettings {
  try {
    return {
      baseUrl: localStorage.getItem(KEY_BASE) || DEFAULT_LLM_SETTINGS.baseUrl,
      apiKey: localStorage.getItem(KEY_API) || '',
      model: localStorage.getItem(KEY_MODEL) || DEFAULT_LLM_SETTINGS.model,
    }
  } catch {
    return { ...DEFAULT_LLM_SETTINGS }
  }
}

export function saveLlmSettings(s: LlmSettings): void {
  try {
    localStorage.setItem(KEY_BASE, s.baseUrl.trim() || DEFAULT_LLM_SETTINGS.baseUrl)
    localStorage.setItem(KEY_API, s.apiKey.trim())
    localStorage.setItem(KEY_MODEL, s.model.trim() || DEFAULT_LLM_SETTINGS.model)
  } catch {
    /* storage unavailable — settings stay in memory for this tab */
  }
}

export const LLM_SYSTEM_PROMPT = [
  'You are GateKeep\'s AI security analyst. You receive an INDICATOR SUMMARY produced by GateKeep\'s local scanner (rule engine + an on-device ML model). You never see the raw file or the target website itself — only extracted indicators — so reason about likely behaviour, never claim certainty.',
  'Answer in plain text with exactly these four sections:',
  'VERDICT: one sentence (Safe to open / Caution / Do not open) and why in one clause.',
  'BEHAVIOUR: 1-2 sentences on what this payload or URL would most likely do if opened (e.g. dropper, credential harvest, benign installer).',
  'KEY REASONS: up to 3 short bullets, each starting with "- ".',
  'NEXT STEPS: up to 3 short bullets, each starting with "- ".',
  'Maximum 180 words total. No markdown beyond the bullets. Do not invent indicators that are not in the summary.',
].join(' ')

/** Build the compact indicator packet sent to the LLM (deterministic, capped). */
export function buildLlmUserPrompt(report: ScanReport): string {
  const lines: string[] = []
  const cap = (s: string, n: number) => (s.length > n ? s.slice(0, n) + '…' : s)

  if (report.kind === 'url') {
    lines.push('SCAN TYPE: URL / link guard')
    lines.push(`TARGET: ${cap(report.normalizedUrl, 300)}`)
    lines.push(`TRUST SCORE: ${report.score}/100 → ${report.verdict}`)
    const d = report.domain
    lines.push(
      `DOMAIN: registrable=${d.registrableDomain} subdomain=${d.subdomain || '—'} tld=.${d.tld}` +
        `${d.isIP ? ' [RAW IP]' : ''}${d.isPunycode ? ' [PUNYCODE]' : ''}` +
        `${d.typosquat ? ` [TYPOSQUAT of ${d.typosquat.targetDomain}]` : ''}` +
        `${d.isSubdomainImpersonation ? ` [SUBDOMAIN IMPERSONATION of ${d.impersonatedBrand ?? 'brand'}]` : ''}` +
        `${d.isSharedHosting ? ` [SHARED HOSTING: ${d.sharedHostingPlatform}]` : ''}` +
        `${d.tldSwap ? ` [LOOK-ALIKE TLD: ${d.tldSwap.targetDomain}]` : ''}` +
        `${d.brandEmbedding ? ` [BRAND EMBEDDED: ${d.brandEmbedding.targetDomain}]` : ''}`,
    )
    if (report.github) {
      const g = report.github
      lines.push(
        `GITHUB: ${g.fullName} — ${g.ageDays}d old, ${g.stars}★, ${g.forks} forks, license=${g.license ?? 'none'}${g.release ? `, release=${g.release.tag} (${g.release.assets.length} assets)` : ''}`,
      )
    } else if (report.isGithubRelease) {
      lines.push('GITHUB: release URL but live metadata lookup failed (rate-limited/offline) — reputation UNVERIFIED')
    }
    if (report.downloadExtension) {
      lines.push(`DIRECT PAYLOAD: ${report.fileName ?? report.downloadExtension} (extension ${report.downloadExtension})`)
    }
  } else {
    lines.push('SCAN TYPE: FILE (bytes inspected locally, never uploaded)')
    lines.push(`TARGET: ${cap(report.name, 200)} — ${report.size} bytes`)
    lines.push(`TRUST SCORE: ${report.score}/100 → ${report.verdict}`)
    lines.push(`SHA-256: ${report.sha256}`)
    lines.push(
      `TYPE: ${report.magic.label} (declared ext ${report.extension || 'none'}${report.isDoubleExtension ? ', DOUBLE EXTENSION' : ''}) · entropy ${report.entropy.toFixed(2)}/8 (${report.entropyFlag})`,
    )
    if (report.archive) {
      const a = report.archive
      lines.push(
        `ARCHIVE: ${a.fileCount} files, ${a.nestedPayloads.length} nested payload(s), ${a.scriptFindings.length} script finding(s)${a.isApk ? `, APK dangerous perms: ${a.apkPermissions?.dangerous.join(', ') || 'none'}` : ''}`,
      )
      if (a.nestedPayloads.length > 0) {
        lines.push(`NESTED: ${a.nestedPayloads.slice(0, 8).map((e) => e.path).join(' | ')}`)
      }
    }
    if (report.scriptFindings.length > 0) {
      lines.push('SCRIPT EVIDENCE:')
      for (const s of report.scriptFindings.slice(0, 12)) {
        lines.push(`  - [${s.severity}] ${s.source}:${s.line} ${s.label} — ${cap(s.excerpt, 160)}`)
      }
    }
  }

  lines.push('FINDINGS:')
  const ordered = [...report.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity))
  for (const f of ordered.slice(0, 14)) {
    lines.push(`  - [${f.severity}] ${f.title} — ${cap(f.detail, 220)}`)
  }

  if (report.kind === 'url' && report.ml) {
    const ml = report.ml
    lines.push(
      `ML MODEL: ${ml.model.name} v${ml.model.version} → p(malicious)=${ml.maliciousProbability.toFixed(3)} (${ml.band}); ` +
        `top factors: ${ml.contributions.slice(0, 4).map((c) => `${c.label} ${c.contribution >= 0 ? '+' : ''}${c.contribution.toFixed(2)}`).join('; ')}`,
    )
  }

  if (report.kind === 'file' && report.textPreview && report.textPreview.trim()) {
    lines.push('SCRIPT/TEXT PREVIEW (first 2000 chars, local excerpt):')
    lines.push(cap(report.textPreview, 2000))
  }

  const prompt = lines.join('\n')
  return prompt.length > 7000 ? prompt.slice(0, 7000) + '\n[truncated]' : prompt
}

function severityRank(s: string): number {
  return { critical: 0, high: 1, medium: 2, low: 3, info: 4, pass: 5 }[s] ?? 6
}

export class LlmError extends Error {}

/**
 * Call the configured OpenAI-compatible endpoint. Returns the assistant text.
 * Throws LlmError with a user-facing message on failure.
 */
export async function runLlmAnalysis(report: ScanReport, settings: LlmSettings): Promise<string> {
  const baseUrl = settings.baseUrl.trim().replace(/\/+$/, '')
  const endpoint = `${baseUrl}/chat/completions`
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (settings.apiKey.trim()) headers.Authorization = `Bearer ${settings.apiKey.trim()}`

  let res: Response
  try {
    res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model: settings.model.trim() || DEFAULT_LLM_SETTINGS.model,
        temperature: 0.2,
        max_tokens: 500,
        messages: [
          { role: 'system', content: LLM_SYSTEM_PROMPT },
          { role: 'user', content: buildLlmUserPrompt(report) },
        ],
      }),
    })
  } catch {
    throw new LlmError(
      `Could not reach ${endpoint}. The browser blocked the request (CORS) or the network failed. Try an endpoint that allows browser calls (OpenRouter, Groq) or a local Ollama started with OLLAMA_ORIGINS="*".`,
    )
  }

  if (res.status === 401) throw new LlmError('The endpoint rejected the API key (401). Check the key — it is stored only in this browser and sent only to the endpoint above.')
  if (res.status === 404) throw new LlmError(`Endpoint or model not found (404). Check the base URL (should end in /v1 for OpenAI-compatible APIs) and the model name.`)
  if (res.status === 429) throw new LlmError('Rate limited (429) by the endpoint. Wait a moment and retry.')
  if (!res.ok) throw new LlmError(`Endpoint returned HTTP ${res.status}. Retry in a moment.`)

  const body = (await res.json().catch(() => null)) as {
    choices?: { message?: { content?: string } }[]
    error?: { message?: string }
  } | null
  const text = body?.choices?.[0]?.message?.content?.trim()
  if (!text) throw new LlmError(body?.error?.message || 'Endpoint returned no content.')
  return text
}
