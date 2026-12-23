import { Loader2, ShieldCheck, FileSearch, Link2, FileUp, Lock } from 'lucide-react'
import type { ScanReport } from '../lib/types'
import LeftPane from './LeftPane'
import CenterPane from './CenterPane'
import VerdictPane from './VerdictPane'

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
        <h2 className="mt-4 text-lg font-bold text-zinc-50">Run your first inspection</h2>
        <p className="mt-1.5 text-[13px] leading-relaxed text-mut">
          Paste a suspicious link above, drop a file, or fire a one-click preset. The full evidence report —
          artifacts, threat breakdown, and a plain-English verdict — appears here in a 3-pane inspector.
        </p>
        <div className="mt-5 grid gap-2 text-left sm:grid-cols-3">
          {[
            { icon: Link2, t: '1 · Link guard', d: 'Typosquats, homographs, raw IPs, HTTP and live GitHub publisher trust — without downloading the payload.' },
            { icon: FileUp, t: '2 · File guard', d: 'Real SHA-256, magic-byte spoof detection, JSZip unpacking and script-pattern scanning in a Web Worker.' },
            { icon: FileSearch, t: '3 · Verdict', d: 'A 0–100 trust score, “Should I open this?”, sandbox steps, and optional VirusTotal hash lookup.' },
          ].map((c) => (
            <div key={c.t} className="rounded-xl border border-hairline bg-obsidian px-3.5 py-3">
              <c.icon className="h-4 w-4 text-emerald-300" />
              <div className="mt-2 text-[12.5px] font-semibold text-zinc-100">{c.t}</div>
              <div className="mt-1 text-[11.5px] leading-relaxed text-mut">{c.d}</div>
            </div>
          ))}
        </div>
        <div className="mt-4 inline-flex items-center gap-1.5 font-mono text-[10.5px] text-dim">
          <Lock className="h-3 w-3 text-emerald-400" /> 100% client-side · no uploads · no tracking · works offline for files (GitHub/VT need network)
        </div>
      </div>
    </section>
  )
}

export function LoadingInspector({ status }: { status: string }) {
  return (
    <section className="rise">
      <div className="mb-3 flex items-center gap-2.5 rounded-xl border border-emerald-400/20 bg-emerald-400/[0.05] px-4 py-3">
        <Loader2 className="h-4 w-4 shrink-0 animate-spin text-emerald-300" />
        <span className="font-mono text-[12px] text-emerald-100/90">{status || 'Inspecting locally…'}</span>
        <span className="ml-auto hidden font-mono text-[10px] text-dim sm:block">STAY ON THIS TAB — NOTHING IS UPLOADED</span>
      </div>
      <div className="grid gap-3 lg:grid-cols-[340px_minmax(0,1fr)_360px]">
        <SkeletonPane label="Left · Artifacts" />
        <SkeletonPane label="Center · Threat breakdown" />
        <SkeletonPane label="Right · Verdict" />
      </div>
    </section>
  )
}

export default function Inspector({ report }: { report: ScanReport }) {
  return (
    <section className="rise">
      <div className="mb-3 flex flex-wrap items-center gap-2 font-mono text-[11px] text-dim">
        <span className="rounded-full border border-hairline bg-panel px-2.5 py-1">
          {report.kind === 'file' ? <>FILE · <span className="text-zinc-100">{report.name}</span></> : <>URL · <span className="text-zinc-100">{report.hostname}</span></>}
        </span>
        <span className="rounded-full border border-hairline bg-panel px-2.5 py-1">SCORE <span className="font-bold text-zinc-100">{report.score}/100</span></span>
        <span className="rounded-full border border-hairline bg-panel px-2.5 py-1">{new Date(report.scannedAt).toLocaleString()}</span>
        <span className="ml-auto hidden items-center gap-1.5 md:inline-flex"><Lock className="h-3 w-3 text-emerald-400" /> Computed on-device</span>
      </div>
      <div className="grid items-start gap-3 lg:h-[720px] lg:grid-cols-[340px_minmax(0,1fr)_360px]">
        <div className="rise rise-1 min-h-0 lg:h-full"><LeftPane report={report} /></div>
        <div className="rise rise-2 min-h-0 lg:h-full"><CenterPane report={report} /></div>
        <div className="rise rise-3 min-h-0 lg:h-full"><VerdictPane report={report} /></div>
      </div>
    </section>
  )
}
