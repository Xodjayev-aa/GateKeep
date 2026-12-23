import { CheckCircle2, XCircle, AlertTriangle, Info, Terminal, Globe, PackageSearch } from 'lucide-react'
import type { ScanReport, Severity } from '../lib/types'
import { PanelTitle, SeverityBadge, severityStyles } from './ui'
import { cn } from '../lib/cn'

const sevOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4, pass: 5 }

function statusIcon(status: string) {
  if (status === 'pass') return <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
  if (status === 'fail') return <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
  if (status === 'warn') return <AlertTriangle className="h-4 w-4 shrink-0 text-amber-300" />
  return <Info className="h-4 w-4 shrink-0 text-sky-300" />
}

export default function CenterPane({ report }: { report: ScanReport }) {
  const findings = [...report.findings].sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity])
  const isFile = report.kind === 'file'

  return (
    <section className="flex min-h-0 flex-col overflow-hidden rounded-2xl border border-hairline bg-panel">
      <PanelTitle
        kicker="Center pane · Evidence"
        title={isFile ? 'Visual Threat Breakdown' : 'Domain Checks & Redirect Map'}
        right={
          <span className="font-mono text-[10px] font-semibold tabular text-mut">
            {findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length} serious · {findings.length} checks
          </span>
        }
      />
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
        {/* Findings */}
        <div className="space-y-2">
          {findings.map((f) => (
            <article key={f.id} className={cn('rounded-xl border bg-obsidian px-3.5 py-3', f.severity === 'pass' ? 'border-hairline' : f.severity === 'critical' || f.severity === 'high' ? 'border-rose-500/20' : f.severity === 'medium' ? 'border-amber-400/20' : 'border-hairline')}>
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-2.5">
                  <span className={cn('mt-1.5 h-2 w-2 shrink-0 rounded-full', severityStyles[f.severity].dot)} />
                  <div className="min-w-0">
                    <h3 className="text-[13px] font-semibold leading-snug text-zinc-50">{f.title}</h3>
                    <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.16em] text-dim">{f.category}</div>
                  </div>
                </div>
                <SeverityBadge severity={f.severity} />
              </div>
              <p className="mt-2 text-[12.5px] leading-relaxed text-zinc-300">{f.detail}</p>
              {f.evidence && <code className="mt-2 block break-all rounded-lg border border-hairline bg-panel px-2.5 py-1.5 font-mono text-[10.5px] leading-relaxed text-mut">{f.evidence}</code>}
            </article>
          ))}
          {findings.length === 0 && <div className="rounded-xl border border-hairline bg-obsidian px-3 py-3 text-[12px] text-mut">No checks produced findings.</div>}
        </div>

        {/* Script payload signatures */}
        {isFile && report.scriptFindings.length > 0 && (
          <div className="mt-4">
            <h3 className="mb-2 flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
              <Terminal className="h-3.5 w-3.5" /> Detected payload signatures ({report.scriptFindings.length})
            </h3>
            <div className="overflow-hidden rounded-xl border border-hairline">
              {report.scriptFindings.map((s, i) => (
                <div key={`${s.patternId}-${i}`} className="border-b border-hairline bg-obsidian px-3 py-2.5 last:border-b-0">
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-[12px] font-semibold text-zinc-100">{s.label}</span>
                    <SeverityBadge severity={s.severity} />
                  </div>
                  <div className="mt-0.5 font-mono text-[10px] text-dim">{s.source}:{s.line}</div>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-mut">{s.detail}</p>
                  <code className="mt-1.5 block break-all rounded-md bg-panel px-2 py-1 font-mono text-[10px] leading-relaxed text-zinc-300">{s.excerpt}</code>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* URL: domain checks + redirect map */}
        {!isFile && (
          <>
            <div className="mt-4">
              <h3 className="mb-2 flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
                <Globe className="h-3.5 w-3.5" /> Domain checks ({report.domainChecks.length})
              </h3>
              <div className="overflow-hidden rounded-xl border border-hairline">
                {report.domainChecks.map((c) => (
                  <div key={c.id} className="flex items-start gap-2.5 border-b border-hairline bg-obsidian px-3 py-2.5 last:border-b-0">
                    {statusIcon(c.status)}
                    <div className="min-w-0">
                      <div className="text-[12px] font-semibold text-zinc-100">{c.label}</div>
                      <div className="mt-0.5 text-[11.5px] leading-relaxed text-mut">{c.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-4">
              <h3 className="mb-2 flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
                <PackageSearch className="h-3.5 w-3.5" /> Archive / Redirect Map
              </h3>
              <ol className="relative ml-3 space-y-0 border-l border-hairline pl-5">
                {report.redirectMap.map((s) => (
                  <li key={s.step} className="relative py-2.5">
                    <span className={cn('absolute -left-[27px] top-3.5 flex h-4 w-4 items-center justify-center rounded-full border font-mono text-[8px] font-bold', s.status === 'pass' ? 'border-emerald-400/40 bg-obsidian text-emerald-300' : s.status === 'fail' ? 'border-rose-500/40 bg-obsidian text-rose-300' : s.status === 'warn' ? 'border-amber-400/40 bg-obsidian text-amber-200' : 'border-hairline bg-obsidian text-mut')}>
                      {s.step}
                    </span>
                    <div className="text-[12.5px] font-semibold text-zinc-100">{s.label}</div>
                    <div className="mt-0.5 break-all text-[11.5px] leading-relaxed text-mut">{s.detail}</div>
                  </li>
                ))}
              </ol>
              <p className="mt-1 text-[11px] leading-relaxed text-dim">This map is built from parsing (and, for GitHub, the public API). GateKeep deliberately never follows the chain into the payload itself.</p>
            </div>
          </>
        )}

        {/* File: archive map summary */}
        {isFile && report.archive && (
          <div className="mt-4 rounded-xl border border-hairline bg-obsidian px-3.5 py-3">
            <h3 className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
              <PackageSearch className="h-3.5 w-3.5" /> Archive map
            </h3>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {[
                `${report.archive.fileCount} files`,
                `${report.archive.nestedPayloads.length} nested payload(s)`,
                `${report.archive.scriptFindings.length} script hit(s)`,
                report.archive.isApk ? 'Android APK' : 'ZIP container',
                report.archive.compressionRatio ? `${report.archive.compressionRatio.toFixed(1)}× expansion` : 'streamed',
              ].map((t) => (
                <span key={t} className="rounded-full border border-hairline bg-panel px-2 py-0.5 font-mono text-[10px] text-zinc-300">{t}</span>
              ))}
            </div>
            {report.archive.flags.length > 0 && (
              <div className="mt-2 font-mono text-[10px] text-dim">flags: {report.archive.flags.join(' · ')}</div>
            )}
          </div>
        )}
      </div>
    </section>
  )
}
