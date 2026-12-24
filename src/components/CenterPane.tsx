import { CheckCircle2, XCircle, AlertTriangle, Info, Terminal, Globe, PackageSearch, Brain } from 'lucide-react'
import type { ScanReport, Severity } from '../lib/types'
import { PanelTitle, SeverityBadge, severityStyles } from './ui'
import { cn } from '../lib/cn'

function fmtVal(v: number): string {
  return Number.isInteger(v) ? String(v) : v.toFixed(2)
}

const sevOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4, pass: 5 }

function statusIcon(status: string) {
  if (status === 'pass') return <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
  if (status === 'fail') return <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
  if (status === 'warn') return <AlertTriangle className="h-4 w-4 shrink-0 text-amber-300" />
  return <Info className="h-4 w-4 shrink-0 text-sky-300" />
}

export default function CenterPane({ report }: { report: ScanReport }) {
  const findings = [...report.findings].sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity])
  // Problems first; the checks that passed collapse into one quiet section
  // at the bottom so the answer isn't buried under green rows.
  const mainFindings = findings.filter((f) => f.severity !== 'pass')
  const passFindings = findings.filter((f) => f.severity === 'pass')
  const isFile = report.kind === 'file'
  const ml = report.kind === 'url' ? report.ml : undefined

  return (
    <section className="flex max-h-full min-h-0 min-w-0 flex-col overflow-hidden rounded-2xl border border-hairline bg-panel">
      <PanelTitle
        kicker="Step 2 · The evidence"
        title={isFile ? 'Why we think so' : 'Website checks, in plain English'}
        right={
          <span className="font-mono text-[10px] font-semibold tabular text-mut">
            {mainFindings.length === 0 ? 'No problems found' : `${mainFindings.length} thing${mainFindings.length === 1 ? '' : 's'} to know`}
          </span>
        }
      />
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
        {/* Findings */}
        <div className="space-y-2">
          {mainFindings.map((f) => (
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
          {mainFindings.length === 0 && (
            <div className="rounded-xl border border-emerald-400/25 bg-emerald-400/[0.06] px-3.5 py-3 text-[12.5px] leading-relaxed text-emerald-100/90">
              <span className="font-semibold text-emerald-200">No problems found.</span> Everything GateKeep checked passed — see the green checks below for exactly what was verified.
            </div>
          )}
        </div>

        {/* On-device ML threat model (URL scans) */}
        {ml && (
          <div className="mt-4">
            <h3 className="mb-2 flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
              <Brain className="h-3.5 w-3.5" /> On-device ML model — {ml.model.name} v{ml.model.version}
            </h3>
            <div className="rounded-xl border border-hairline bg-obsidian px-3.5 py-3">
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-[12.5px] text-zinc-300">Probability this link is malicious</span>
                <span
                  className={cn(
                    'font-mono text-[16px] font-bold tabular',
                    ml.maliciousProbability >= 0.85 ? 'text-rose-300'
                      : ml.maliciousProbability >= 0.6 ? 'text-amber-200'
                        : ml.maliciousProbability <= 0.15 ? 'text-emerald-300' : 'text-zinc-200',
                  )}
                >
                  {(ml.maliciousProbability * 100).toFixed(1)}%
                </span>
              </div>
              <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-panel">
                <div
                  className={cn(
                    'h-full rounded-full transition-all duration-700',
                    ml.maliciousProbability >= 0.85 ? 'bg-rose-500/80'
                      : ml.maliciousProbability >= 0.6 ? 'bg-amber-400/80'
                        : ml.maliciousProbability <= 0.15 ? 'bg-emerald-400/80' : 'bg-zinc-500/80',
                  )}
                  style={{ width: `${Math.max(1.5, ml.maliciousProbability * 100)}%` }}
                />
              </div>
              <div className="mt-1 flex justify-between font-mono text-[9px] tracking-widest text-dim">
                <span>BENIGN</span>
                <span>BAND: {ml.band.toUpperCase().replace('-', ' ')}</span>
                <span>MALICIOUS</span>
              </div>

              <div className="mt-3.5 space-y-1.5">
                <div className="font-mono text-[9px] font-semibold uppercase tracking-[0.16em] text-dim">
                  What moved the score — exact log-odds contributions
                </div>
                {ml.contributions.slice(0, 6).map((c) => {
                  const maxAbs = Math.max(...ml.contributions.map((x) => Math.abs(x.contribution)), 1e-9)
                  const w = Math.min(50, (Math.abs(c.contribution) / maxAbs) * 50)
                  return (
                    <div key={c.feature} className="flex items-center gap-2">
                      <span className="w-40 shrink-0 truncate text-[11px] text-zinc-300" title={c.label}>{c.label}</span>
                      <div className="relative h-2.5 flex-1" aria-hidden>
                        <div className="absolute inset-y-0 left-1/2 w-px bg-zinc-700" />
                        {c.contribution >= 0 ? (
                          <div className="absolute inset-y-0 left-1/2 rounded-r-sm bg-rose-500/70" style={{ width: `${w}%` }} />
                        ) : (
                          <div className="absolute inset-y-0 right-1/2 rounded-l-sm bg-emerald-500/70" style={{ width: `${w}%` }} />
                        )}
                      </div>
                      <span className={cn('w-12 shrink-0 text-right font-mono text-[10px] tabular', c.contribution >= 0 ? 'text-rose-300' : 'text-emerald-300')}>
                        {c.contribution >= 0 ? '+' : ''}{c.contribution.toFixed(2)}
                      </span>
                      <span className="w-14 shrink-0 text-right font-mono text-[10px] text-dim">x={fmtVal(c.value)}</span>
                    </div>
                  )
                })}
              </div>

              <p className="mt-3 border-t border-zinc-800/70 pt-2 font-mono text-[9.5px] leading-relaxed text-dim">
                {ml.model.featureCount} lexical features · logistic regression · trained {ml.model.trainedAt} on{' '}
                {ml.model.datasetRows.toLocaleString()} real URLs (PhishTank/OpenPhish vs Alexa/Common Crawl) ·
                {ml.model.testAuc != null && <> group-disjoint test AUC {ml.model.testAuc.toFixed(4)}</>}
                {ml.model.oodAuc != null && <> · independent 10k holdout AUC {ml.model.oodAuc.toFixed(4)}</>} ·
                weights in <span className="text-zinc-500">src/lib/ml/url_model.json</span> · inference runs locally in &lt;1 ms, no network
              </p>
            </div>
          </div>
        )}

        {passFindings.length > 0 && (
          <details className="group mt-3 rounded-xl border border-hairline bg-obsidian">
            <summary className="flex cursor-pointer list-none items-center gap-2 px-3.5 py-2.5 text-[12px] font-semibold text-emerald-200 [&::-webkit-details-marker]:hidden">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              Checks that passed ({passFindings.length})
              <span className="ml-auto font-mono text-[10px] font-semibold text-dim group-open:hidden">SHOW</span>
              <span className="ml-auto hidden font-mono text-[10px] font-semibold text-dim group-open:inline">HIDE</span>
            </summary>
            <div className="space-y-2 px-3.5 pb-3.5 pt-1">
              {passFindings.map((f) => (
                <div key={f.id} className="border-t border-zinc-800/70 pt-2.5 first:border-t-0 first:pt-0">
                  <div className="flex items-start gap-2.5">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <div className="min-w-0">
                      <div className="text-[12.5px] font-semibold text-zinc-100">{f.title}</div>
                      <p className="mt-0.5 text-[11.5px] leading-relaxed text-mut">{f.detail}</p>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </details>
        )}

        {/* Script payload signatures */}
        {isFile && report.scriptFindings.length > 0 && (
          <div className="mt-4">
            <h3 className="mb-2 flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
              <Terminal className="h-3.5 w-3.5" /> Suspicious commands found in the script ({report.scriptFindings.length})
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
                <Globe className="h-3.5 w-3.5" /> Website checks ({report.domainChecks.length})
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
                <PackageSearch className="h-3.5 w-3.5" /> How this link gets to the download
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
              <p className="mt-1 text-[11px] leading-relaxed text-dim">We build this map by reading the link (and, for GitHub, asking GitHub who published it). We never follow the link into the download itself — that would defeat the purpose.</p>
            </div>
          </>
        )}

        {/* File: archive map summary */}
        {isFile && report.archive && (
          <div className="mt-4 rounded-xl border border-hairline bg-obsidian px-3.5 py-3">
            <h3 className="flex items-center gap-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">
              <PackageSearch className="h-3.5 w-3.5" /> Archive summary
            </h3>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {[
                `${report.archive.fileCount} files`,
                `${report.archive.nestedPayloads.length} hidden runnable file(s)`,
                `${report.archive.scriptFindings.length} suspicious script finding(s)`,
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
