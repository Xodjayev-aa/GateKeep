import { useCallback, useEffect, useRef, useState } from 'react'
import { ShieldCheck, Cpu, WifiOff, AlertTriangle, History, Trash2, X, Puzzle, Link2, FileUp, BadgeCheck } from 'lucide-react'
import UrlScanner from './components/UrlScanner'
import Dropzone from './components/Dropzone'
import Inspector, { EmptyInspector, LoadingInspector } from './components/Inspector'
import { verdictStyles, VerdictBadge } from './components/ui'
import type { ScanReport } from './lib/types'
import { inspectUrl, extractUrlParam } from './lib/inspectUrl'
import { inspectFileInWorker } from './lib/inspectService'
import { preset1, preset2, preset3, sampleScript } from './lib/presets'
import { cn } from './lib/cn'

interface HistoryItem {
  id: string
  label: string
  kind: 'file' | 'url'
  score: number
  verdict: ScanReport['verdict']
  at: string
}

const HISTORY_KEY = 'gatekeep_history_v1'

function loadHistory(): HistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw) as HistoryItem[]
    return Array.isArray(parsed) ? parsed.slice(0, 12) : []
  } catch {
    return []
  }
}

export default function App() {
  const [report, setReport] = useState<ScanReport | null>(null)
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [activePreset, setActivePreset] = useState<number | null>(null)
  const [history, setHistory] = useState<HistoryItem[]>(loadHistory)
  const [workerNote, setWorkerNote] = useState(true)
  const inspectorRef = useRef<HTMLDivElement>(null)
  const runIdRef = useRef(0)
  const deepLinkRef = useRef(false)
  const [deepLinkUrl, setDeepLinkUrl] = useState<string | null>(null)

  useEffect(() => {
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(0, 12))) } catch { /* ignore */ }
  }, [history])

  const scrollToInspector = () => {
    requestAnimationFrame(() => inspectorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }))
  }

  const finish = useCallback((r: ScanReport, label: string) => {
    setReport(r)
    setHistory((h) => [{ id: r.id, label, kind: r.kind, score: r.score, verdict: r.verdict, at: r.scannedAt }, ...h].slice(0, 12))
    setBusy(false)
    setStatus('')
    setActivePreset(null)
    scrollToInspector()
  }, [])

  const fail = useCallback((message: string) => {
    setError(message)
    setBusy(false)
    setStatus('')
    setActivePreset(null)
  }, [])

  const handleUrl = useCallback(async (url: string, viaExtension = false) => {
    const run = ++runIdRef.current
    setBusy(true); setError(null); setStatus(viaExtension ? 'Chrome extension intercepted a risky download — auto-inspecting its URL before you open it…' : 'Parsing URL host & checking it against typosquat / homograph rules…')
    try {
      const r = await inspectUrl(url, 'local')
      if (runIdRef.current !== run) return
      finish(r, r.fileName ? `${r.hostname}/${r.fileName}` : r.hostname)
    } catch (e) {
      if (runIdRef.current !== run) return
      fail(e instanceof Error ? e.message : 'URL inspection failed.')
    }
  }, [finish, fail])

  // ?url= deep link (GateKeep Chrome extension / shared links): read once on
  // page load, prefill the scanner, auto-run the URL inspector, then scrub
  // the parameter from the address bar so a refresh doesn't re-scan.
  useEffect(() => {
    if (deepLinkRef.current) return
    const param = extractUrlParam(window.location.search)
    if (!param) return
    deepLinkRef.current = true
    setDeepLinkUrl(param)
    try {
      const clean = new URL(window.location.href)
      clean.searchParams.delete('url')
      window.history.replaceState({}, '', clean.toString())
    } catch { /* history API unavailable — scan still runs */ }
    void handleUrl(param, true)
  }, [handleUrl])

  const handleFile = useCallback(async (file: File) => {
    const run = ++runIdRef.current
    setBusy(true); setError(null); setStatus(`Reading “${file.name}” locally (no upload)…`)
    try {
      const r = await inspectFileInWorker(file, file.name, (s) => { if (runIdRef.current === run) setStatus(s) })
      if (runIdRef.current !== run) return
      finish(r, file.name)
    } catch (e) {
      if (runIdRef.current !== run) return
      fail(e instanceof Error ? e.message : 'File inspection failed. The file may be too large for in-browser analysis (try < 200 MB).')
    }
  }, [finish, fail])

  const handlePreset = useCallback(async (n: 1 | 2 | 3) => {
    const run = ++runIdRef.current
    setBusy(true); setError(null); setActivePreset(n)
    setStatus(n === 3 ? 'Preset 3: querying live GitHub metadata for microsoft/vscode…' : n === 2 ? 'Preset 2: generating a disguised ZIP in your browser, then unpacking it…' : 'Preset 1: dissecting the typosquatted installer URL…')
    try {
      const r = n === 1 ? await preset1() : n === 2 ? await preset2() : await preset3()
      if (runIdRef.current !== run) return
      finish(r, r.kind === 'file' ? r.name : r.hostname)
    } catch (e) {
      if (runIdRef.current !== run) return
      fail(e instanceof Error ? e.message : 'Preset failed.')
    }
  }, [finish, fail])

  const handleSample = useCallback(async () => {
    const run = ++runIdRef.current
    setBusy(true); setError(null); setStatus('Scanning sample PowerShell script locally…')
    try {
      const r = await sampleScript()
      if (runIdRef.current !== run) return
      finish(r, r.name)
    } catch (e) {
      if (runIdRef.current !== run) return
      fail(e instanceof Error ? e.message : 'Sample scan failed.')
    }
  }, [finish, fail])

  return (
    <div className="min-h-screen bg-obsidian text-zinc-50">
      <div className="grid-bg pointer-events-none fixed inset-0" aria-hidden />
      <div className="pointer-events-none fixed inset-x-0 top-0 h-72 bg-gradient-to-b from-emerald-500/[0.07] via-transparent to-transparent" aria-hidden />

      <div className="relative mx-auto max-w-[1440px] px-4 pb-16 sm:px-6 lg:px-8">
        {/* Header */}
        <header className="flex flex-wrap items-center gap-3 border-b border-hairline py-4">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-400/10 text-emerald-300 shadow-glow">
              <ShieldCheck className="h-5 w-5" />
            </span>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-[17px] font-bold tracking-tight">GateKeep</h1>
                <span className="rounded-full border border-hairline bg-panel px-2 py-0.5 font-mono text-[9px] font-bold tracking-widest text-mut">v1.2</span>
              </div>
              <p className="font-mono text-[11px] text-dim">Pre-Download File &amp; Link Guard — inspect before you open.</p>
            </div>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400/25 bg-emerald-400/[0.07] px-2.5 py-1 font-mono text-[10px] font-semibold text-emerald-200">
              <span className="pulse-ring h-1.5 w-1.5 rounded-full bg-emerald-400" /> 100% CLIENT-SIDE
            </span>
            <span className="hidden items-center gap-1.5 rounded-full border border-hairline bg-panel px-2.5 py-1 font-mono text-[10px] font-semibold text-mut sm:inline-flex">
              <Cpu className="h-3 w-3 text-emerald-400" /> WEB WORKER ENGINE
            </span>
            <span className="hidden items-center gap-1.5 rounded-full border border-violet-400/25 bg-violet-400/[0.07] px-2.5 py-1 font-mono text-[10px] font-semibold text-violet-200 lg:inline-flex">
              <Cpu className="h-3 w-3 text-violet-300" /> ON-DEVICE ML MODEL
            </span>
            <span className="hidden items-center gap-1.5 rounded-full border border-hairline bg-panel px-2.5 py-1 font-mono text-[10px] font-semibold text-mut md:inline-flex">
              <WifiOff className="h-3 w-3 text-emerald-400" /> FILES NEVER LEAVE THIS TAB
            </span>
            <a href="https://github.com/Xodjayev-aa/GateKeep/tree/main/extension" target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 rounded-full border border-hairline bg-panel px-2.5 py-1 font-mono text-[10px] font-semibold text-mut transition hover:border-emerald-400/40 hover:text-emerald-200">
              <Puzzle className="h-3 w-3 text-emerald-400" /> GET THE CHROME EXTENSION
            </a>
          </div>
        </header>

        {/* Hero strip */}
        <div className="py-6">
          <h2 className="max-w-3xl text-[26px] font-bold leading-tight tracking-tight sm:text-[34px]">
            Did someone send you a suspicious file or link?
            <span className="block text-zinc-400">Check it here first — <span className="text-emerald-300">before you open it.</span></span>
          </h2>
          <p className="mt-2.5 max-w-2xl text-[13.5px] leading-relaxed text-mut">
            Paste the link they sent you, or drop the file you downloaded. GateKeep checks it right here in your
            browser — real fingerprint (SHA-256), real file type, what's hidden inside archives, dangerous
            script commands, and whether the website name is a fake look-alike. You get a clear verdict in plain English.
          </p>
          <ol className="mt-5 grid gap-2 sm:grid-cols-3">
            {[
              { icon: Link2, n: '1', t: 'Paste a link or drop a file', d: 'Use either box below — or tap a preset to see examples.' },
              { icon: FileUp, n: '2', t: 'We check it on this device', d: 'Nothing is uploaded and the download itself is never fetched.' },
              { icon: BadgeCheck, n: '3', t: 'Read the verdict, then decide', d: 'Safe, be careful, or don’t open — with the reasons shown.' },
            ].map((s) => (
              <li key={s.n} className="flex items-start gap-3 rounded-xl border border-hairline bg-panel px-4 py-3">
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-emerald-400/30 bg-emerald-400/10 font-mono text-[12px] font-bold text-emerald-300">{s.n}</span>
                <span className="min-w-0">
                  <span className="block text-[13px] font-semibold text-zinc-50">{s.t}</span>
                  <span className="mt-0.5 block text-[11.5px] leading-relaxed text-mut">{s.d}</span>
                </span>
              </li>
            ))}
          </ol>
        </div>

        {workerNote && (
          <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-hairline bg-panel px-4 py-2.5">
            <Cpu className="mt-0.5 h-4 w-4 shrink-0 text-emerald-300" />
            <p className="text-[12px] leading-relaxed text-mut">
              <span className="font-semibold text-zinc-100">How privacy works here:</span> dropped files are read into memory and analysed by a{' '}
              <span className="font-mono text-zinc-100">Web Worker</span> on this device. URL scans only parse the string — plus, for GitHub
              releases, a public metadata call to <span className="font-mono text-zinc-100">api.github.com</span>. The target file is never downloaded.
            </p>
            <button type="button" aria-label="Dismiss" onClick={() => setWorkerNote(false)} className="ml-auto shrink-0 text-dim hover:text-zinc-100"><X className="h-4 w-4" /></button>
          </div>
        )}

        {/* Inputs */}
        <div className="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h2 className="text-[15px] font-bold text-zinc-50">Step 1 — Check something</h2>
          <p className="text-[12px] text-dim">Pick whichever you have: a link someone sent you, or a file already on your device.</p>
        </div>
        <div className="grid gap-4 lg:grid-cols-2">
          <UrlScanner busy={busy} activePreset={activePreset} onScan={(u) => void handleUrl(u)} onPreset={handlePreset} initialUrl={deepLinkUrl} />
          <Dropzone busy={busy} onFile={handleFile} onSampleScript={handleSample} />
        </div>

        {error && (
          <div className="mt-4 flex items-start gap-3 rounded-xl border border-rose-500/30 bg-rose-500/[0.07] px-4 py-3.5" role="alert">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-300" />
            <div>
              <div className="text-[13px] font-semibold text-rose-100">Inspection couldn’t complete</div>
              <div className="mt-0.5 text-[12.5px] leading-relaxed text-rose-100/80">{error}</div>
            </div>
            <button type="button" aria-label="Dismiss error" onClick={() => setError(null)} className="ml-auto shrink-0 text-rose-200/70 hover:text-rose-100"><X className="h-4 w-4" /></button>
          </div>
        )}

        {/* Inspector */}
        <div ref={inspectorRef} className="mt-5 scroll-mt-4">
          {busy ? <LoadingInspector status={status} /> : report ? <Inspector report={report} /> : <EmptyInspector />}
        </div>

        {/* History */}
        {history.length > 0 && (
          <section className="mt-5 rounded-2xl border border-hairline bg-panel">
            <div className="flex items-center justify-between border-b border-hairline px-5 py-3">
              <h3 className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-dim">
                <History className="h-3.5 w-3.5" /> Your recent checks ({history.length}) — only on this device
              </h3>
              <button type="button" onClick={() => { setHistory([]); try { localStorage.removeItem(HISTORY_KEY) } catch { /* ignore */ } }} className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold text-dim transition hover:text-rose-300">
                <Trash2 className="h-3 w-3" /> CLEAR
              </button>
            </div>
            <ul className="divide-y divide-hairline">
              {history.map((h) => (
                <li key={h.id} className="flex flex-wrap items-center gap-2.5 px-5 py-2.5">
                  <span className="rounded border border-hairline bg-obsidian px-1.5 py-0.5 font-mono text-[9px] font-bold tracking-widest text-mut">{h.kind.toUpperCase()}</span>
                  <span className="min-w-0 flex-1 truncate font-mono text-[12px] text-zinc-200">{h.label}</span>
                  <span className="font-mono text-[11px] tabular text-dim">{new Date(h.at).toLocaleTimeString()}</span>
                  <span className={cn('font-mono text-[12px] font-bold tabular', verdictStyles[h.verdict].text)}>{h.score}</span>
                  <VerdictBadge verdict={h.verdict} />
                </li>
              ))}
            </ul>
            <div className="px-5 py-2 font-mono text-[10px] text-dim">History is stored only in this browser (names + scores — never file contents).</div>
          </section>
        )}

        {/* Footer / honesty box */}
        <footer className="mt-5 rounded-2xl border border-hairline bg-panel px-5 py-4">
          <div className="grid gap-3 md:grid-cols-3">
            <div>
              <div className="font-mono text-[10px] font-bold tracking-[0.16em] text-emerald-300">WHAT GATEKEEP PROVES</div>
              <p className="mt-1.5 text-[12px] leading-relaxed text-mut">Exact SHA-256, true file type from magic bytes, archive contents, script text patterns, domain/publisher reputation — and a trained ML model (36 URL features, 340k-URL corpus) that runs on-device with per-feature explanations.</p>
            </div>
            <div>
              <div className="font-mono text-[10px] font-bold tracking-[0.16em] text-amber-300">WHAT IT CANNOT PROVE</div>
              <p className="mt-1.5 text-[12px] leading-relaxed text-mut">Heuristics can miss novel malware, encrypted payloads, or logic bombs. A Safe score means “no red flags found”, not “guaranteed clean”. When in doubt, sandbox it.</p>
            </div>
            <div>
              <div className="font-mono text-[10px] font-bold tracking-[0.16em] text-zinc-300">NUMBER NOTES</div>
              <p className="mt-1.5 text-[12px] leading-relaxed text-mut">Trust starts at 100; critical −38, high −20, medium −10, low −4. Any critical caps the verdict at Dangerous; two highs do too. Unknown binaries and unverifiable GitHub downloads are capped at Caution — bytes alone can't prove who published them.</p>
            </div>
          </div>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-3 font-mono text-[10px] text-dim">
            <span>GATEKEEP · REACT + TYPESCRIPT + JSZIP · WEB WORKER · ON-DEVICE ML · MIT</span>
            <span>NEVER UPLOADS YOUR FILES — EVER</span>
          </div>
        </footer>
      </div>
    </div>
  )
}
