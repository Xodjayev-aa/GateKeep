import { describe, it, expect } from 'vitest'
import { inspectUrl } from './inspectUrl'
import { preset2, sampleScript } from './presets'
import { buildLlmUserPrompt, LLM_SYSTEM_PROMPT, DEFAULT_LLM_SETTINGS, loadLlmSettings } from './llm'

describe('LLM indicator packet (buildLlmUserPrompt)', () => {
  it('summarises a URL scan with target, verdict, findings and ML output', async () => {
    const report = await inspectUrl('http://185.220.101.47/setup.exe')
    const prompt = buildLlmUserPrompt(report)
    expect(prompt).toContain('SCAN TYPE: URL')
    expect(prompt).toContain('185.220.101.47')
    expect(prompt).toContain('TRUST SCORE:')
    expect(prompt).toContain('→ Dangerous')
    expect(prompt).toContain('[RAW IP]')
    expect(prompt).toContain('FINDINGS:')
    expect(prompt).toContain('[high]')
    expect(prompt).toContain('ML MODEL: GateKeep-URL-Net')
    expect(prompt.length).toBeLessThanOrEqual(7100)
  })

  it('summarises a file scan with hash, type, archive and script evidence', async () => {
    const report = await preset2()
    const prompt = buildLlmUserPrompt(report)
    expect(prompt).toContain('SCAN TYPE: FILE')
    expect(prompt).toContain('SHA-256:')
    expect(prompt).toContain('ARCHIVE:')
    expect(prompt).toContain('NESTED:')
    expect(prompt).toContain('SCRIPT EVIDENCE:')
    expect(prompt).not.toContain('undefined')
    expect(prompt.length).toBeLessThanOrEqual(7100)
  })

  it('includes the script text excerpt for script files', async () => {
    const report = await sampleScript()
    const prompt = buildLlmUserPrompt(report)
    expect(prompt).toContain('SCRIPT/TEXT PREVIEW')
    expect(prompt).toContain('DownloadString')
    expect(prompt.length).toBeLessThanOrEqual(7100)
  })

  it('is deterministic for the same report', async () => {
    const a = await inspectUrl('https://secure-paypal.com/login')
    const b = { ...a, id: a.id } // same content
    expect(buildLlmUserPrompt(a)).toBe(buildLlmUserPrompt(b as typeof a))
  })

  it('system prompt pins the output contract', () => {
    expect(LLM_SYSTEM_PROMPT).toContain('VERDICT:')
    expect(LLM_SYSTEM_PROMPT).toContain('BEHAVIOUR:')
    expect(LLM_SYSTEM_PROMPT).toContain('KEY REASONS:')
    expect(LLM_SYSTEM_PROMPT).toContain('NEXT STEPS:')
    expect(LLM_SYSTEM_PROMPT).toContain('never claim certainty')
  })

  it('has sane defaults and never throws when storage is unavailable', () => {
    expect(DEFAULT_LLM_SETTINGS.baseUrl).toBe('https://api.openai.com/v1')
    expect(DEFAULT_LLM_SETTINGS.model).toBe('gpt-4o-mini')
    expect(loadLlmSettings().baseUrl.length).toBeGreaterThan(0)
  })
})
