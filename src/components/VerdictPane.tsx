import { useEffect, useMemo, useState } from 'react'
import { ShieldCheck, ShieldAlert, ShieldX, KeyRound, Eye, EyeOff, Search, Loader2, ExternalLink, FlaskConical, Check, Bot } from 'lucide-react'
import type { ScanReport } from '../lib/types'
import { PanelTitle, VerdictBadge, verdictStyles } from './ui'
import { cn } from '../lib/cn'
import { runLlmAnalysis, loadLlmSettings, saveLlmSettings, type LlmSettings } from '../lib/llm'

function ScoreRing({ score, verdict }: { score: number; verdict: ScanReport['verdict'] }) {
  const r = 52
  const c = 2 * Math.PI * r
  const filled = (score / 100) * c
  const color = verdictStyles[verdict].ring
  const Icon = verdict === 'Safe' ? ShieldCheck : verdict === 'Caution' ? ShieldAlert : ShieldX
  return (
    <div className="relative mx-auto h-[132px] w-[132px]">
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="#27272A" strokeWidth="7" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={color} strokeWidth="7" strokeLinecap="round" strokeDasharray={`${filled} ${c}`} className="transition-all duration-700" />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <Icon className="h-5 w-5" style={{ color }} />
        <div className="mt-0.5 font-mono text-[30px] font-bold leading-none tabular" style={{ color }}>{score}</div>
        <div className="mt-1 font-mono text-[9px] font-semibold tracking-[0.2em] text-dim">TRUST SCORE</div>
      </div>
    </div>
  )
}

interface VtResult {
  kind: 'ok' | 'notfound' | 'error'
  message: string
  malicious?: number
  suspicious?: number
  harmless?: number
  undetected?: number
  reputation?: number
  names?: string[]
  tags?: string[]
  scanDate?: string
}

export default function VerdictPane({ report }: { report: ScanReport }) {
  const style = verdictStyles[report.verdict]
  const [checked, setChecked] = useState<boolean[]>(() => report.sandboxSteps.map(() => false))
  useEffect(() => {
    setChecked(report.sandboxSteps.map(() => false))
    setVtResult(null)
    setLlmResult(null)
    setLlmError(null)
    if (report.kind === 'file') setHash(report.sha256)
  }, [report.id]) // eslint-disable-line react-hooks/exhaustive-deps

  // ---- LLM deep analysis (BYOK, OpenAI-compatible endpoint) ----
  const [llm, setLlm] = useState<LlmSettings>(() => loadLlmSettings())
  const [llmShowKey, setLlmShowKey] = useState(false)
  const [llmBusy, setLlmBusy] = useState(false)
  const [llmResult, setLlmResult] = useState<string | null>(null)
  const [llmError, setLlmError] = useState<string | null>(null)
  const llmKeyless = /localhost|127\.0\.0\.1/.test(llm.baseUrl)
  const llmReady = (llm.apiKey.trim().length > 0 || llmKeyless) && llm.baseUrl.trim().length > 0

  const runLlm = async () => {
    if (!llmReady || llmBusy) return
    saveLlmSettings(llm)
    setLlmBusy(true)
    setLlmResult(null)
    setLlmError(null)
    try {
      setLlmResult(await runLlmAnalysis(report, llm))
    } catch (e) {
      setLlmError(e instanceof Error ? e.message : 'AI analysis failed.')
    } finally {
      setLlmBusy(false)
    }
  }

  // ---- VirusTotal BYOK ----
  const [apiKey, setApiKey] = useState(() => {
    try { return localStorage.getItem('gatekeep_vt_key') ?? '' } catch { return '' }
  })
  const [showKey, setShowKey] = useState(false)
  const [hash, setHash] = useState(report.kind === 'file' ? report.sha256 : '')
  const [vtBusy, setVtBusy] = useState(false)
  const [vtResult, setVtResult] = useState<VtResult | null>(null)

  const hashValid = /^[0-9a-fA-F]{64}$/.test(hash.trim())

  const lookupVt = async () => {
    if (!hashValid || vtBusy) return
    try { if (apiKey.trim()) localStorage.setItem('gatekeep_vt_key', apiKey.trim()) } catch { /* storage unavailable */ }
    setVtBusy(true)
    setVtResult(null)
    try {
      const res = await fetch(`https://www.virustotal.com/api/v3/files/${hash.trim().toLowerCase()}`, {
        headers: apiKey.trim() ? { 'x-apikey': apiKey.trim() } : {},
      })
      if (res.status === 404) {
        setVtResult({ kind: 'notfound', message: 'VirusTotal has never seen this exact hash. That\u2019s neutral news: brand-new files are unknown, not clean. Don\u2019t treat “not found” as “safe”.' })
        return
      }
      if (res.status === 401) {
        setVtResult({ kind: 'error', message: 'VirusTotal rejected the API key (401). Check the key — it lives only in this browser (localStorage), GateKeep never sees it.' })
        return
      }
      if (res.status === 429) {
        setVtResult({ kind: 'error', message: 'VirusTotal free tier is rate-limited (429): 4 lookups/minute. Wait a few seconds and retry.' })
        return
      }
      if (!res.ok) {
        setVtResult({ kind: 'error', message: `VirusTotal returned HTTP ${res.status}. Retry in a moment.` })
        return
      }
      const body = (await res.json()) as { data?: { attributes?: Record<string, unknown> } }
      const attrs = body.data?.attributes ?? {}
      const stats = (attrs.last_analysis_stats ?? {}) as Record<string, number>
      const names = (attrs.names as string[] | undefined) ?? []
      const tags = (attrs.tags as string[] | undefined) ?? []
      setVtResult({
        kind: 'ok',
        message: 'Combined verdict from VirusTotal\u2019s engine pool for this exact SHA-256:',
        malicious: stats.malicious ?? 0,
        suspicious: stats.suspicious ?? 0,
        harmless: stats.harmless ?? 0,
        undetected: stats.undetected ?? 0,
        reputation: typeof attrs.reputation === 'number' ? attrs.reputation : undefined,
        names,
        tags,
        scanDate: typeof attrs.last_analysis_date === 'number' ? new Date(attrs.last_analysis_date * 1000).toISOString() : undefined,
      })
    } catch {
      setVtResult({ kind: 'error', message: 'Network error reaching virustotal.com. The key and hash never left this tab except to VirusTotal itself.' })
    } finally {
      setVtBusy(false)
    }
  }

  const worst = useMemo(() => report.findings.find((f) => f.severity === 'critical') ?? report.findings.find((f) => f.severity === 'high'), [report])

  return (
    <section className="flex max-h-full min-h-0 min-w-0 flex-col overflow-hidden rounded-2xl border border-hairline bg-panel">
      <PanelTitle kicker="Step 3 · Your verdict" title="Should you open this?" right={<VerdictBadge verdict={report.verdict} />} />
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4">
        <ScoreRing score={report.score} verdict={report.verdict} />
        <div className="mt-3 flex justify-center">
          <span className={cn('inline-flex items-center rounded-full border px-3 py-1 font-mono text-[11px] font-bold tracking-widest uppercase', style.badge)}>
            {report.verdict === 'Safe' ? '● SAFE — PROCEED WITH NORMAL CARE' : report.verdict === 'Caution' ? '● CAUTION — VERIFY BEFORE OPENING' : '● DANGEROUS — DO NOT OPEN'}
          </span>
        </div>

        <div className="mt-4 rounded-xl border border-hairline bg-obsidian px-4 py-3">
          <h3 className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">Should I open this?</h3>
          <p className="mt-1.5 text-[13px] leading-relaxed text-zinc-100">{report.recommendation}</p>
          {worst && (
            <div className="mt-2.5 border-t border-zinc-800/80 pt-2 font-mono text-[10.5px] leading-relaxed text-dim">
              Decisive factor: <span className="text-zinc-200">{worst.title}</span>
            </div>
          )}
          <div className="mt-3">
            <div className="relative">
              <div className="flex h-2.5 overflow-hidden rounded-full">
                <div className="bg-rose-500/75" style={{ width: '45%' }} />
                <div className="bg-amber-400/75" style={{ width: '30%' }} />
                <div className="flex-1 bg-emerald-400/75" />
              </div>
              <div
                className="absolute top-1/2 h-4 w-[3px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-white shadow"
                style={{ left: `${Math.max(1, Math.min(99, report.score))}%` }}
                aria-hidden
              />
            </div>
            <div className="mt-1 flex font-mono text-[9px] font-semibold tracking-widest text-dim">
              <span style={{ width: '45%' }}>0–44 DANGEROUS</span>
              <span style={{ width: '30%' }}>45–74 CAUTION</span>
              <span className="flex-1 text-right">75–100 SAFE</span>
            </div>
            <p className="mt-1 text-[10.5px] leading-relaxed text-dim">The white marker shows where this download scored. 75+ means no serious problems were found — it is not a guarantee.</p>
          </div>
        </div>

        <div className="mt-3 rounded-xl border border-hairline bg-obsidian px-4 py-3">
          <h3 className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
            <FlaskConical className="h-3.5 w-3.5 text-emerald-300" /> Do this next — tick each step off
          </h3>
          <ol className="mt-2 space-y-1">
            {report.sandboxSteps.map((step, i) => (
              <li key={i}>
                <label className="flex cursor-pointer items-start gap-2.5 rounded-lg px-1.5 py-1.5 transition hover:bg-white/[0.03]">
                  <button
                    type="button"
                    aria-label={`Mark step done: ${step}`}
                    onClick={(e) => { e.preventDefault(); setChecked((c) => c.map((v, j) => (j === i ? !v : v))) }}
                    className={cn('mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border transition', checked[i] ? 'border-emerald-400 bg-emerald-400 text-black' : 'border-zinc-600 bg-panel text-transparent hover:border-zinc-400')}
                  >
                    <Check className="h-3 w-3" strokeWidth={3.5} />
                  </button>
                  <span className={cn('text-[12px] leading-relaxed', checked[i] ? 'text-dim line-through' : 'text-zinc-200')}>{step}</span>
                </label>
              </li>
            ))}
          </ol>
        </div>

        {/* VirusTotal BYOK */}
        <div className="mt-3 rounded-xl border border-hairline bg-obsidian px-4 py-3">
          <h3 className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
            <KeyRound className="h-3.5 w-3.5 text-emerald-300" /> Double-check on VirusTotal (optional)
          </h3>
          <p className="mt-1.5 text-[11.5px] leading-relaxed text-mut">
            Optional second opinion from 70+ AV engines. Your key is stored only in this browser and sent only to virustotal.com. The file itself is never uploaded — just its SHA-256.
          </p>

          <label className="mt-3 block font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-dim">VirusTotal API key</label>
          <div className="mt-1 flex gap-2">
            <div className="relative flex-1">
              <input
                type={showKey ? 'text' : 'password'}
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="Paste your VT API key (x-apikey)"
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-lg border border-hairline bg-panel py-2 pl-3 pr-9 font-mono text-[11px] text-zinc-100 placeholder:text-zinc-600 outline-none focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/20"
              />
              <button type="button" aria-label={showKey ? 'Hide key' : 'Show key'} onClick={() => setShowKey((v) => !v)} className="absolute right-2 top-1/2 -translate-y-1/2 text-dim hover:text-zinc-200">
                {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>

          <label className="mt-3 block font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-dim">SHA-256 to look up</label>
          <input
            value={hash}
            onChange={(e) => setHash(e.target.value.trim())}
            placeholder={report.kind === 'file' ? 'Filled from this scan' : 'Paste a 64-char SHA-256 (e.g. from a downloaded file)'}
            spellCheck={false}
            autoComplete="off"
            className={cn('mt-1 w-full break-all rounded-lg border bg-panel px-3 py-2 font-mono text-[10.5px] text-zinc-200 outline-none focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/20', hashValid ? 'border-hairline' : 'border-zinc-700')}
          />
          {!hashValid && <div className="mt-1 font-mono text-[10px] text-dim">Needs exactly 64 hex characters{report.kind === 'url' ? ' — URL scans have no file hash; download the file (into quarantine) and drop it here first, or paste a known hash.' : '.'}</div>}

          <button
            type="button"
            disabled={!hashValid || vtBusy || !apiKey.trim()}
            onClick={lookupVt}
            className="mt-3 inline-flex w-full items-center justify-center gap-2 rounded-lg bg-zinc-100 px-4 py-2.5 text-[13px] font-semibold text-black transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-40"
          >
            {vtBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
            Look up hash on VirusTotal
          </button>
          {hashValid && (
            <a
              href={`https://www.virustotal.com/gui/search/${hash.trim().toLowerCase()}`}
              target="_blank"
              rel="noreferrer"
              className="mt-2 inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-hairline bg-panel px-4 py-2 text-[12px] font-semibold text-zinc-200 transition hover:border-emerald-400/40 hover:text-emerald-200"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              No key? Open this fingerprint on VirusTotal.com instead
            </a>
          )}
          {!apiKey.trim() && (
            <div className="mt-1.5 text-center font-mono text-[10px] leading-relaxed text-dim">
              This button needs a free VirusTotal key.{' '}
              <a href="https://www.virustotal.com/gui/my-apikey" target="_blank" rel="noreferrer" className="font-semibold text-emerald-300 underline decoration-emerald-400/40 underline-offset-2 hover:text-emerald-200">
                Get one free (about 1 minute) →
              </a>
              <br />Paste it above — it never leaves this browser except to VirusTotal itself.
            </div>
          )}

          {vtResult && (
            <div className={cn('mt-3 rounded-lg border px-3 py-2.5 text-[12px] leading-relaxed', vtResult.kind === 'ok' ? ((vtResult.malicious ?? 0) > 0 ? 'border-rose-500/25 bg-rose-500/[0.06] text-rose-100/90' : 'border-emerald-400/25 bg-emerald-400/[0.06] text-emerald-100/90') : vtResult.kind === 'notfound' ? 'border-amber-400/25 bg-amber-400/[0.06] text-amber-100/90' : 'border-hairline bg-panel text-zinc-300')}>
              <div>{vtResult.message}</div>
              {vtResult.kind === 'ok' && (
                <>
                  <div className="mt-2 grid grid-cols-4 gap-1.5 text-center">
                    {[
                      { l: 'MALICIOUS', v: vtResult.malicious ?? 0, cls: 'text-rose-300' },
                      { l: 'SUSPICIOUS', v: vtResult.suspicious ?? 0, cls: 'text-amber-200' },
                      { l: 'HARMLESS', v: vtResult.harmless ?? 0, cls: 'text-emerald-300' },
                      { l: 'UNDETECTED', v: vtResult.undetected ?? 0, cls: 'text-zinc-300' },
                    ].map((s) => (
                      <div key={s.l} className="rounded-md border border-hairline bg-obsidian px-1 py-1.5">
                        <div className={cn('font-mono text-[15px] font-bold tabular', s.cls)}>{s.v}</div>
                        <div className="font-mono text-[8px] tracking-widest text-dim">{s.l}</div>
                      </div>
                    ))}
                  </div>
                  {(vtResult.names?.length ?? 0) > 0 && <div className="mt-2 break-all font-mono text-[10px] text-mut">Known as: {vtResult.names!.slice(0, 3).join(' · ')}</div>}
                  {(vtResult.tags?.length ?? 0) > 0 && <div className="mt-1 font-mono text-[10px] text-dim">Tags: {vtResult.tags!.join(', ')}</div>}
                </>
              )}
              {hashValid && (
                <a href={`https://www.virustotal.com/gui/file/${hash.trim().toLowerCase()}`} target="_blank" rel="noreferrer" className="mt-2 inline-flex items-center gap-1 font-mono text-[11px] font-semibold text-emerald-300 hover:text-emerald-200">
                  Open full VT report <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>
          )}
          <div className="mt-2 font-mono text-[9px] leading-relaxed text-dim">GateKeep heuristic ≠ VirusTotal. If they disagree, believe the worse one.</div>
        </div>

        {/* LLM deep analysis (BYOK) */}
        <div className="mt-3 rounded-xl border border-hairline bg-obsidian px-4 py-3">
          <h3 className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
            <Bot className="h-3.5 w-3.5 text-emerald-300" /> AI deep analysis — ask an LLM (optional)
          </h3>
          <p className="mt-1.5 text-[11.5px] leading-relaxed text-mut">
            The local ML model above runs on every scan with no key. For a second opinion in natural language, this sends the
            scan's <span className="text-zinc-200">indicator summary</span> (findings, domain facts, model scores — not your file
            bytes, unless you include the script excerpt shown in the summary) to an OpenAI-compatible endpoint you configure.
            Key and settings stay in this browser and go only to that endpoint.
          </p>

          <div className="mt-3 grid gap-2">
            <div className="grid grid-cols-2 gap-2">
              <label className="block">
                <span className="font-mono text-[9.5px] font-semibold uppercase tracking-[0.14em] text-dim">Model</span>
                <input
                  value={llm.model}
                  onChange={(e) => setLlm((s) => ({ ...s, model: e.target.value }))}
                  placeholder="gpt-4o-mini"
                  spellCheck={false}
                  autoComplete="off"
                  className="mt-1 w-full rounded-lg border border-hairline bg-panel px-2.5 py-1.5 font-mono text-[11px] text-zinc-100 placeholder:text-zinc-600 outline-none focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/20"
                />
              </label>
              <label className="block">
                <span className="font-mono text-[9.5px] font-semibold uppercase tracking-[0.14em] text-dim">API key {llmKeyless && <span className="text-emerald-400">(not needed for localhost)</span>}</span>
                <div className="relative mt-1">
                  <input
                    type={llmShowKey ? 'text' : 'password'}
                    value={llm.apiKey}
                    onChange={(e) => setLlm((s) => ({ ...s, apiKey: e.target.value }))}
                    placeholder="sk-… (optional for local Ollama)"
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-hairline bg-panel py-1.5 pl-2.5 pr-8 font-mono text-[11px] text-zinc-100 placeholder:text-zinc-600 outline-none focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/20"
                  />
                  <button type="button" aria-label={llmShowKey ? 'Hide key' : 'Show key'} onClick={() => setLlmShowKey((v) => !v)} className="absolute right-2 top-1/2 -translate-y-1/2 text-dim hover:text-zinc-200">
                    {llmShowKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </label>
            </div>
            <label className="block">
              <span className="font-mono text-[9.5px] font-semibold uppercase tracking-[0.14em] text-dim">OpenAI-compatible base URL</span>
              <input
                value={llm.baseUrl}
                onChange={(e) => setLlm((s) => ({ ...s, baseUrl: e.target.value }))}
                placeholder="https://api.openai.com/v1"
                spellCheck={false}
                autoComplete="off"
                className="mt-1 w-full rounded-lg border border-hairline bg-panel px-2.5 py-1.5 font-mono text-[11px] text-zinc-100 placeholder:text-zinc-600 outline-none focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/20"
              />
            </label>
          </div>

          <button
            type="button"
            disabled={!llmReady || llmBusy}
            onClick={() => void runLlm()}
            className="mt-3 inline-flex w-full items-center justify-center gap-2 rounded-lg bg-zinc-100 px-4 py-2.5 text-[13px] font-semibold text-black transition hover:bg-white disabled:cursor-not-allowed disabled:opacity-40"
          >
            {llmBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Bot className="h-4 w-4" />}
            {llmBusy ? 'Analysing indicators…' : 'Run AI deep analysis'}
          </button>
          {!llm.apiKey.trim() && !llmKeyless && (
            <div className="mt-1.5 text-center font-mono text-[9.5px] leading-relaxed text-dim">
              Needs an API key for that endpoint — or point the base URL at a local Ollama (<span className="text-zinc-400">http://localhost:11434/v1</span>, no key).
            </div>
          )}

          {llmError && (
            <div className="mt-3 rounded-lg border border-amber-400/25 bg-amber-400/[0.06] px-3 py-2.5 text-[11.5px] leading-relaxed text-amber-100/90">
              {llmError}
            </div>
          )}

          {llmResult && (
            <div className="mt-3 rounded-lg border border-emerald-400/25 bg-emerald-400/[0.05] px-3 py-2.5">
              <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.16em] text-emerald-300">
                LLM assessment · {llm.model} via {llm.baseUrl.replace(/^https?:\/\//, '').slice(0, 40)}
              </div>
              <div className="mt-1.5 whitespace-pre-wrap text-[12px] leading-relaxed text-zinc-200">{llmResult}</div>
              <div className="mt-2 font-mono text-[9px] leading-relaxed text-dim">
                Model output is an opinion, not evidence — GateKeep's local findings above are the ground truth for this scan.
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
