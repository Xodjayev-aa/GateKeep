import { useState } from 'react'
import { Copy, Check, File, Folder, FileCode2, FileArchive, ShieldAlert, Star, GitFork, Eye, CalendarDays, Scale, ExternalLink } from 'lucide-react'
import type { ScanReport } from '../lib/types'
import { formatBytes } from '../lib/hash'
import { PanelTitle, KvRow } from './ui'
import { cn } from '../lib/cn'

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      aria-label={label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text)
          setCopied(true)
          setTimeout(() => setCopied(false), 1600)
        } catch { /* clipboard unavailable */ }
      }}
      className="inline-flex shrink-0 items-center gap-1 rounded-md border border-hairline bg-obsidian px-2 py-1 font-mono text-[10px] font-semibold text-mut transition hover:border-zinc-600 hover:text-zinc-100"
    >
      {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
      {copied ? 'COPIED' : 'COPY'}
    </button>
  )
}

function entryIcon(path: string, isDir: boolean, isPayload: boolean) {
  if (isDir) return <Folder className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
  if (isPayload) return <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-400" />
  const ext = path.slice(path.lastIndexOf('.')).toLowerCase()
  if (['.ps1', '.bat', '.vbs', '.js', '.sh', '.py', '.hta'].includes(ext)) return <FileCode2 className="h-3.5 w-3.5 shrink-0 text-amber-300" />
  if (['.zip', '.rar', '.7z', '.apk'].includes(ext)) return <FileArchive className="h-3.5 w-3.5 shrink-0 text-sky-300" />
  return <File className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
}

export default function LeftPane({ report }: { report: ScanReport }) {
  const [showFullHash, setShowFullHash] = useState(false)

  if (report.kind === 'file') {
    const entropyPct = Math.round((report.entropy / 8) * 100)
    return (
      <section className="flex min-h-0 flex-col overflow-hidden rounded-2xl border border-hairline bg-panel">
        <PanelTitle kicker="Step 2 · The basics" title="What this file really is" right={<span className="rounded-full border border-hairline bg-obsidian px-2 py-0.5 font-mono text-[10px] font-semibold text-mut">{report.source === 'preset' ? 'PRESET' : 'YOUR FILE'}</span>} />
        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
          <div className="rounded-xl border border-hairline bg-obsidian p-3">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="break-all font-mono text-[13px] font-bold text-zinc-50">{report.name}</div>
                <div className="mt-0.5 font-mono text-[11px] text-dim">{formatBytes(report.size)} · {report.size.toLocaleString()} bytes</div>
              </div>
              <span className={cn('shrink-0 rounded-full border px-2 py-0.5 font-mono text-[9px] font-bold tracking-widest', report.isDoubleExtension ? 'border-rose-500/30 bg-rose-500/10 text-rose-200' : 'border-emerald-400/25 bg-emerald-400/10 text-emerald-200')}>
                {report.isDoubleExtension ? '⚠ TWO endings — disguised?' : 'One normal ending ✓'}
              </span>
            </div>

            <div className="mt-3 divide-y divide-zinc-800/70 border-t border-zinc-800/70 pt-1">
              <KvRow label="Real type (from its bytes)">{report.magic.label}</KvRow>
              <KvRow label="First bytes (proof)">{report.magic.signatureHex || '—'}</KvRow>
              <KvRow label="Name ending (.exe, .pdf…)">{report.extension || '(none)'}</KvRow>
              <KvRow label="Scrambled / packed look?">
                <span className={cn(report.entropyFlag === 'high' ? 'text-amber-300' : report.entropyFlag === 'elevated' ? 'text-amber-200' : 'text-emerald-300')}>
                  {report.entropyFlag === 'high' ? 'Yes — looks packed or encrypted' : report.entropyFlag === 'elevated' ? 'A bit — somewhat packed' : 'No — looks normal'}
                  <span className="text-dim"> ({report.entropy.toFixed(1)}/8)</span>
                </span>
              </KvRow>
            </div>
            <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-zinc-800">
              <div className={cn('h-full rounded-full transition-all', report.entropy > 7.5 ? 'bg-amber-400' : report.entropy > 7 ? 'bg-amber-300/70' : 'bg-emerald-400')} style={{ width: `${entropyPct}%` }} />
            </div>
            <div className="mt-1 flex justify-between font-mono text-[9px] text-dim"><span>0 · PLAIN / READABLE</span><span>8 · SCRAMBLED / PACKED</span></div>
            <p className="mt-1.5 text-[10.5px] leading-relaxed text-dim">Normal documents score low. Packed malware and encrypted installers score high — worth a closer look.</p>

            <div className="mt-3 border-t border-zinc-800/70 pt-3">
              <div className="mb-1.5 flex items-center justify-between">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-dim">Fingerprint (SHA-256)</span>
                <CopyButton text={report.sha256} label="Copy SHA-256 hash" />
              </div>
              <p className="mb-1.5 text-[10.5px] leading-relaxed text-dim">A unique ID for this exact file. Change even 1 byte and it changes completely. Paste it into VirusTotal, or compare it with the hash on the publisher\u2019s official website.</p>
              <button type="button" onClick={() => setShowFullHash((v) => !v)} className="w-full break-all text-left font-mono text-[11px] leading-relaxed text-zinc-300 hover:text-white" title="Toggle full hash">
                {showFullHash ? report.sha256 : `${report.sha256.slice(0, 24)}…${report.sha256.slice(-8)}`}
                <span className="ml-2 text-[9px] text-dim">{showFullHash ? 'TAP TO TRUNCATE' : 'TAP FOR FULL'}</span>
              </button>
            </div>
          </div>

          {report.archive ? (
            <div className="mt-3">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">Unpacked safely here · {report.archive.fileCount} files</h3>
                <span className="font-mono text-[10px] text-mut">{report.archive.format}</span>
              </div>
              <div className="rounded-xl border border-hairline bg-obsidian p-2 font-mono text-[11px]">
                <div className="flex items-center gap-2 px-2 py-1 text-zinc-300">
                  <FileArchive className="h-3.5 w-3.5 text-sky-300" />
                  <span className="truncate">{report.name}</span>
                  <span className="ml-auto shrink-0 text-dim">{formatBytes(report.archive.totalUncompressedSize)} unpacked</span>
                </div>
                {report.archive.entries.map((e) => (
                  <div key={e.path} className="flex items-center gap-2 rounded-md px-2 py-1 hover:bg-white/[0.03]" style={{ paddingLeft: `${8 + e.depth * 14}px` }}>
                    {entryIcon(e.path, e.isDirectory, e.isExecutable || e.isScript)}
                    <span className={cn('min-w-0 truncate', e.isExecutable || e.isScript ? 'font-semibold text-rose-100' : 'text-zinc-400')}>{e.path.split('/').pop()}</span>
                    {e.isDoubleExtension && <span className="shrink-0 rounded border border-rose-500/30 bg-rose-500/10 px-1 py-px text-[8px] font-bold text-rose-200">2×EXT</span>}
                    {e.isScript && <span className="shrink-0 rounded border border-amber-400/30 bg-amber-400/10 px-1 py-px text-[8px] font-bold text-amber-200">SCRIPT</span>}
                    {e.hasTraversal && <span className="shrink-0 rounded border border-rose-500/30 bg-rose-500/10 px-1 py-px text-[8px] font-bold text-rose-200">../</span>}
                    <span className="ml-auto shrink-0 tabular text-dim">{e.size != null ? formatBytes(e.size) : ''}</span>
                  </div>
                ))}
                {report.archive.compressionRatio !== null && report.archive.compressionRatio > 2 && (
                  <div className="px-2 pb-1 pt-2 text-[10px] text-dim">Compression ratio ≈ {report.archive.compressionRatio.toFixed(1)}× ({formatBytes(report.archive.compressedSize)} → {formatBytes(report.archive.totalUncompressedSize)})</div>
                )}
              </div>
              {report.archive.nestedPayloads.length > 0 ? (
                <div className="mt-2 rounded-lg border border-rose-500/20 bg-rose-500/[0.06] px-3 py-2 text-[11.5px] leading-relaxed text-rose-100/90">
                  <span className="font-semibold text-rose-200">Hidden runnable files inside:</span> {report.archive.nestedPayloads.map((e) => e.path).join(' · ')}
                </div>
              ) : null}
              {report.archive.apkPermissions && (report.archive.apkPermissions.dangerous.length > 0 || report.archive.apkPermissions.other.length > 0) && (
                <div className="mt-2 rounded-lg border border-hairline bg-obsidian px-3 py-2.5">
                  <div className="mb-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-dim">Permissions this app asks for</div>
                  {report.archive.apkPermissions.dangerous.length > 0 && (
                    <div className="mb-1.5 flex flex-wrap gap-1">
                      {report.archive.apkPermissions.dangerous.map((perm) => (
                        <span key={perm} className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[9px] font-bold text-rose-200">{perm}</span>
                      ))}
                    </div>
                  )}
                  {report.archive.apkPermissions.other.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {report.archive.apkPermissions.other.map((perm) => (
                        <span key={perm} className="rounded border border-hairline bg-panel px-1.5 py-0.5 font-mono text-[9px] text-mut">{perm}</span>
                      ))}
                    </div>
                  )}
                  <p className="mt-1.5 text-[10.5px] leading-relaxed text-dim">Red = sensitive access (messages, contacts, camera, location…). Ask why a flashlight app needs it.</p>
                </div>
              )}
            </div>
          ) : report.textPreview ? (
            <div className="mt-3">
              <h3 className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">Script text (first part)</h3>
              <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-xl border border-hairline bg-obsidian p-3 font-mono text-[10.5px] leading-relaxed text-zinc-400">{report.textPreview.slice(0, 3000)}</pre>
            </div>
          ) : (
            <div className="mt-3 rounded-xl border border-hairline bg-obsidian px-3 py-2.5 text-[11.5px] leading-relaxed text-mut">
              {report.magic.detail}
            </div>
          )}

          <div className="mt-3 font-mono text-[10px] text-dim">
            Checked {new Date(report.scannedAt).toLocaleTimeString()} · done on this device — nothing was uploaded
          </div>
        </div>
      </section>
    )
  }

  // URL mode — left pane becomes target / publisher breakdown
  const gh = report.github
  return (
    <section className="flex min-h-0 flex-col overflow-hidden rounded-2xl border border-hairline bg-panel">
      <PanelTitle kicker="Step 2 · The basics" title="What this link really is" right={<span className="rounded-full border border-hairline bg-obsidian px-2 py-0.5 font-mono text-[10px] font-semibold text-mut">{report.source === 'preset' ? 'PRESET' : 'URL SCAN'}</span>} />
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">
        <div className="rounded-xl border border-hairline bg-obsidian p-3">
          <div className="break-all font-mono text-[12px] font-bold leading-relaxed text-zinc-50">{report.normalizedUrl}</div>
          <div className="mt-3 divide-y divide-zinc-800/70 border-t border-zinc-800/70 pt-1">
            <KvRow label="Encrypted? (HTTPS)"><span className={report.protocol === 'https:' ? 'text-emerald-300' : 'text-rose-300'}>{report.protocol.replace(':', '').toUpperCase()}</span></KvRow>
            <KvRow label="Website it goes to">{report.hostname}</KvRow>
            <KvRow label="Real website (ignore the rest)">{report.registrableDomain}</KvRow>
            <KvRow label="Extra words in front">{report.subdomain || '—'}</KvRow>
            <KvRow label="Page / file path">{report.path}</KvRow>
            <KvRow label="File it would download">{report.fileName ?? '— (landing page)'}</KvRow>
          </div>
          <div className="mt-2 flex justify-end"><CopyButton text={report.normalizedUrl} label="Copy normalized URL" /></div>
        </div>

        {report.isGithubRelease ? (
          <div className="mt-3">
            <h3 className="mb-2 font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-dim">Who published this — live from GitHub</h3>
            {gh ? (
              <div className="rounded-xl border border-hairline bg-obsidian p-3">
                <a href={gh.htmlUrl} target="_blank" rel="noreferrer" className="flex items-center gap-1.5 font-mono text-[13px] font-bold text-zinc-50 hover:text-emerald-300">
                  {gh.fullName} <ExternalLink className="h-3.5 w-3.5 text-dim" />
                </a>
                {gh.description && <p className="mt-1 text-[12px] leading-relaxed text-mut">{gh.description}</p>}
                <div className="mt-3 grid grid-cols-2 gap-2 text-center">
                  {[
                    { icon: Star, v: gh.stars.toLocaleString(), l: 'STARS' },
                    { icon: GitFork, v: gh.forks.toLocaleString(), l: 'FORKS' },
                    { icon: Eye, v: gh.watchers.toLocaleString(), l: 'WATCHERS' },
                    { icon: CalendarDays, v: gh.ageDays >= 365 ? `${(gh.ageDays / 365.25).toFixed(1)} yrs` : `${gh.ageDays} days`, l: 'REPO AGE' },
                  ].map((s) => (
                    <div key={s.l} className="rounded-lg border border-hairline bg-panel px-2 py-2">
                      <s.icon className="mx-auto h-3.5 w-3.5 text-dim" />
                      <div className="mt-1 font-mono text-[13px] font-bold tabular text-zinc-50">{s.v}</div>
                      <div className="font-mono text-[9px] tracking-widest text-dim">{s.l}</div>
                    </div>
                  ))}
                </div>
                <div className="mt-3 divide-y divide-zinc-800/70 border-t border-zinc-800/70 pt-1">
                  <KvRow label="Created">{gh.createdAt ? gh.createdAt.slice(0, 10) : '—'}</KvRow>
                  <KvRow label="License">{gh.license ?? 'None declared'}</KvRow>
                  <KvRow label="Status">{gh.archived ? 'Archived (read-only)' : 'Active'}</KvRow>
                  <KvRow label="Open issues">{gh.openIssues.toLocaleString()}</KvRow>
                </div>
                {gh.release && (
                  <div className="mt-3 border-t border-zinc-800/70 pt-3">
                    <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-dim">Release {gh.release.tag}</div>
                    <div className="mt-1.5 space-y-1">
                      {gh.release.assets.map((a) => (
                        <div key={a.name} className="flex items-center justify-between gap-2 rounded-md bg-panel px-2 py-1.5 font-mono text-[10.5px]">
                          <span className="min-w-0 truncate text-zinc-200">{a.name}</span>
                          <span className="shrink-0 tabular text-dim">{formatBytes(a.size)}</span>
                        </div>
                      ))}
                      {gh.release.assets.length === 0 && <div className="text-[11px] text-dim">No assets listed via the API — this project may link its files from the release page itself.</div>}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="rounded-xl border border-amber-400/20 bg-amber-400/[0.06] p-3 text-[12px] leading-relaxed text-amber-100/90">
                <span className="font-semibold text-amber-200">Live lookup unavailable:</span> {report.githubFetchError ?? 'GitHub API could not be reached.'}
                <div className="mt-1 text-amber-100/70">The github.com domain itself is still verified. Re-scan when the API rate limit resets (60 req/hr unauthenticated) or you’re back online.</div>
                <div className="mt-2 flex items-center gap-1.5 font-mono text-[10px] text-mut"><Scale className="h-3 w-3" /> {report.githubOwner}/{report.githubRepo}{report.githubTag ? ` @ ${report.githubTag}` : ''}</div>
              </div>
            )}
          </div>
        ) : (
          <div className="mt-3 rounded-xl border border-hairline bg-obsidian px-3 py-2.5 text-[12px] leading-relaxed text-mut">
            This is not a GitHub release link, so the verdict comes from the website checks in the middle pane. If you download anything from it, drop the file into GateKeep before opening it.
          </div>
        )}
      </div>
    </section>
  )
}
