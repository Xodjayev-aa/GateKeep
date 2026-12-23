import { Loader2, ShieldCheck, ShieldAlert, ShieldX, FileSearch, Link2, FileUp, Lock, CheckCircle2, Circle } from 'lucide-react'
import type { ScanReport } from '../lib/types'
import LeftPane from './LeftPane'
import CenterPane from './CenterPane'
import VerdictPane from './VerdictPane'
import { verdictStyles } from './ui'
import { cn } from '../lib/cn'

const VERDICT_PLAIN: Record<ScanReport['verdict'], string> = {
  Safe: 'Looks safe to open',
  Caution: 'Be careful — verify before opening',
  Dangerous: "Don't open this",
}

function SkeletonPane({ label }: { label: string }) {
  return (
    <div className="rounded-2xl border border-hairline bg-panel p-4">
      <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-dim">{label}</div>
      <div className="mt-4 space-y-2.5">
        {[90, 65, 80, 45, 70].map((w, i) => (
          <div key={i} className="h-3 animate-pulse rounded bg-zinc-800/80" style={{ width: `${w}%` }} />
        ))}
      </div>
    </div>
  )
}

export function EmptyInspector() {
  return (
    <section className="rounded-2xl border border-hairline bg-panel px-5 py-8">
      <div className="mx-auto max-w-2xl text-center">
        <span className="inline-flex h-12 w-12 items-center justify-center rounded-2xl border border-emerald-400/25 bg-emerald-400/10 text-emerald-300">
          <ShieldCheck className="h-6 w-6" />
        </span>
        <h2 className="mt-4 text-lg font-bold text-zinc-50">Nothing checked yet</h2>
        <p className="mt-1.5 text-[13px] leading-relaxed text-mut">
          Paste a suspicious link above, drop a file, or tap a preset to try it. Your result appears right here:
          first a clear verdict, then the evidence behind it — all computed in this browser tab.
        </p>
        <div className="mt-5 grid gap-2 text-left sm:grid-cols-3">
          {[
            { icon: Link2, t: '1 · Check a link', d: 'We look at the website name for fakes (like micros0ft.com), raw IP addresses and unsafe http:// links — without downloading anything.' },
            { icon: FileUp, t: '2 · Check a file', d: 'We compute its fingerprint, check its real type (catches renamed .exe files), unpack archives, and read scripts for dangerous commands.' },
            { icon: FileSearch, t: '3 · Get a clear verdict', d: 'A score from 0–100, a plain-English "should I open this?", safe next steps, and an optional VirusTotal double-check.' },
          ].map((c) => (
            <div key={c.t} className="rounded-xl border border-hairline bg-obsidian px-3.5 py-3">
              <c.icon className="h-4 w-4 text-emerald-300" />
              <div className="mt-2 text-[12.5px] font-semibold text-zinc-100">{c.t}</div>
              <div className="mt-1 text-[11.5px] leading-relaxed text-mut">{c.d}</div>
            </div>
          ))}
        </div>
        <div className="mt-4 inline-flex items-center gap-1.5 font-mono text-[10.5px] text-dim">
          <Lock className="h-3 w-3 text-emerald-400" /> Nothing is uploaded · no account needed · file checks work offline
        </div>
      </div>
    </section>
  )
}

const LOAD_STEPS = ['Getting your link or file', 'Inspecting it here in your browser', 'Scoring the risk'] as const

function activeLoadStep(status: string): number {
  const s = status.toLowerCase()
  if (s.includes('complete')) return 2
  if (s.includes('worker') || s.includes('hash') || s.includes('unpack') || s.includes('magic') || s.includes('script') || s.includes('scanning') || s.includes('checking')) return 1
  return 0
}

export function LoadingInspector({ status }: { status: string }) {
  const active = activeLoadStep(status)
  return (
    <section className="rise">
      <div className="mb-3 rounded-xl border border-emerald-400/20 bg-emerald-400/[0.05] px-4 py-3.5">
        <div className="flex items-center gap-2.5">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-emerald-300" />
          <span className="font-mono text-[12px] text-emerald-100/90">{status || 'Inspecting locally…'}</span>
        </div>
        <ol className="mt-3 flex flex-col gap-1.5 sm:flex-row sm:gap-6">
          {LOAD_STEPS.map((label, i) => (
            <li key={label} className={cn('flex items-center gap-2 text-[12px]', i < active ? 'text-emerald-300' : i === active ? 'font-semibold text-zinc-100' : 'text-dim')}>
              {i < active ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : i === active ? <Loader2 className="h-4 w-4 shrink-0 animate-spin text-emerald-300" /> : <Circle className="h-4 w-4 shrink-0" />}
              {label}
            </li>
          ))}
        </ol>
        <div className="mt-2 font-mono text-[10px] text-dim">STAY ON THIS TAB — NOTHING IS BEING UPLOADED</div>
      </div>
      <div className="grid gap-3 xl:grid-cols-[320px_minmax(0,1fr)_340px]">
        <SkeletonPane label="What this is" />
        <SkeletonPane label="Why we think so" />
        <SkeletonPane label="Your verdict" />
      </div>
    </section>
  )
}

export default function Inspector({ report }: { report: ScanReport }) {
  const style = verdictStyles[report.verdict]
  const Icon = report.verdict === 'Safe' ? ShieldCheck : report.verdict === 'Caution' ? ShieldAlert : ShieldX
  const serious = report.findings.filter((f) => f.severity === 'critical' || f.severity === 'high')
  const topConcern = serious[0] ?? report.findings.find((f) => f.severity === 'medium')

  return (
    <section className="rise">
      {/* Verdict-first banner: the answer, before any of the evidence. */}
      <div className={cn('mb-3 flex flex-wrap items-center gap-3.5 rounded-2xl border px-4 py-3.5 sm:px-5', style.badge)}>
        <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-white/20 bg-black/25">
          <Icon className="h-5 w-5" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
            <span className="text-[17px] font-bold leading-tight">{VERDICT_PLAIN[report.verdict]}</span>
            <span className="font-mono text-[12px] font-bold tabular opacity-90">Trust score {report.score}/100</span>
          </div>
          <p className="mt-0.5 text-[12.5px] leading-relaxed opacity-90">
            {topConcern
              ? <>Biggest concern: <span className="font-semibold">{topConcern.title}</span> — details in the middle pane.</>
              : 'No serious problems found. Details are in the panes below.'}
          </p>
        </div>
        <div className="min-w-0 text-right">
          <div className="break-all font-mono text-[11px] font-semibold text-zinc-100">
            {report.kind === 'file' ? report.name : report.hostname}
          </div>
          <div className="mt-0.5 inline-flex items-center gap-1.5 font-mono text-[10px] opacity-75">
            <Lock className="h-3 w-3" /> Checked on this device · {new Date(report.scannedAt).toLocaleTimeString()}
          </div>
        </div>
      </div>

      <div className="grid items-start gap-3 xl:h-[720px] xl:grid-cols-[320px_minmax(0,1fr)_340px]">
        <div className="rise rise-1 min-h-0 min-w-0 xl:h-full"><LeftPane report={report} /></div>
        <div className="rise rise-2 min-h-0 min-w-0 xl:h-full"><CenterPane report={report} /></div>
        <div className="rise rise-3 min-h-0 min-w-0 xl:h-full"><VerdictPane report={report} /></div>
      </div>
      <p className="mt-2 text-center font-mono text-[10px] text-dim sm:hidden">Tip: open each pane to see the full evidence — the verdict is step 3.</p>
    </section>
  )
}
