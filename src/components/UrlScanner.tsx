import { useEffect, useState } from 'react'
import { Link2, ScanSearch, ShieldAlert, Archive, BadgeCheck, Loader2, Puzzle } from 'lucide-react'
import { cn } from '../lib/cn'

interface Props {
  busy: boolean
  activePreset: number | null
  onScan: (url: string) => void
  onPreset: (n: 1 | 2 | 3) => void
  /** URL arriving via the ?url= deep link (Chrome extension) — prefilled + auto-scanned by App. */
  initialUrl?: string | null
}

const PRESETS = [
  {
    n: 1 as const,
    icon: ShieldAlert,
    iconCls: 'text-rose-400 border-rose-500/25 bg-rose-500/10',
    title: 'Preset 1: Typosquatted Fake Installer URL',
    desc: 'micros0ft.com — one letter off microsoft.com, serving a fake Windows installer.',
    tag: 'EXPECT: DANGEROUS',
    tagCls: 'text-rose-300 border-rose-500/25 bg-rose-500/10',
  },
  {
    n: 2 as const,
    icon: Archive,
    iconCls: 'text-amber-300 border-amber-400/25 bg-amber-400/10',
    title: 'Preset 2: Disguised Double-Extension ZIP',
    desc: 'A real ZIP generated in your browser: Flight_Itinerary.pdf.exe + photo.jpg.vbs inside.',
    tag: 'EXPECT: DANGEROUS',
    tagCls: 'text-rose-300 border-rose-500/25 bg-rose-500/10',
  },
  {
    n: 3 as const,
    icon: BadgeCheck,
    iconCls: 'text-emerald-300 border-emerald-400/25 bg-emerald-400/10',
    title: 'Preset 3: Verified Open-Source GitHub Release',
    desc: 'microsoft/vscode releases on github.com — live repo age, stars & release metadata.',
    tag: 'EXPECT: SAFE',
    tagCls: 'text-emerald-200 border-emerald-400/25 bg-emerald-400/10',
  },
]

export default function UrlScanner({ busy, activePreset, onScan, onPreset, initialUrl }: Props) {
  const [value, setValue] = useState('')
  const [fromExtension, setFromExtension] = useState(false)

  // Prefill when the page was opened via a ?url= deep link (Chrome extension).
  useEffect(() => {
    if (initialUrl) {
      setValue(initialUrl)
      setFromExtension(true)
    }
  }, [initialUrl])

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (value.trim() && !busy) onScan(value.trim())
  }

  return (
    <section className="min-w-0 rounded-2xl border border-hairline bg-panel shadow-glow">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-5 py-3.5">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-dim">Option A · You have a link</div>
          <h2 className="mt-0.5 text-sm font-semibold text-zinc-100">Check a download link first</h2>
        </div>
        <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-emerald-400/20 bg-emerald-400/5 px-2.5 py-1 font-mono text-[10px] font-semibold text-emerald-300">
          <span className="pulse-ring h-1.5 w-1.5 rounded-full bg-emerald-400" />
          TARGET FILE IS NEVER DOWNLOADED
        </span>
      </div>

      <form onSubmit={submit} className="px-5 pt-4">
        <div className="flex flex-col gap-2 sm:flex-row">
          <label className="relative flex-1">
            <Link2 className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-dim" />
            <input
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="Paste a download link here — e.g. https://…/setup.exe or a GitHub releases page…"
              spellCheck={false}
              autoComplete="off"
              className="w-full rounded-xl border border-hairline bg-obsidian py-3 pl-10 pr-3 font-mono text-[13px] text-zinc-100 placeholder:text-zinc-600 outline-none transition focus:border-emerald-500/50 focus:ring-2 focus:ring-emerald-500/20"
            />
          </label>
          <button
            type="submit"
            disabled={busy || !value.trim()}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-3 text-sm font-semibold text-black transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ScanSearch className="h-4 w-4" />}
            Check this link
          </button>
        </div>
        {fromExtension && (
          <p className="mt-2 inline-flex items-center gap-1.5 rounded-full border border-emerald-400/25 bg-emerald-400/[0.07] px-2.5 py-1 font-mono text-[10px] font-bold tracking-wider text-emerald-200">
            <Puzzle className="h-3 w-3" /> FROM GATEKEEP CHROME EXTENSION · AUTO-SCANNING THE INTERCEPTED DOWNLOAD URL
          </p>
        )}
        <p className="mt-2 font-mono text-[11px] leading-relaxed text-dim">
          In plain terms: we check whether the website name is a fake look-alike of a big brand (like micros0ft.com), a raw IP address, or an unsafe http:// link. For GitHub releases we also check the publisher’s track record live. We never download the file itself.
        </p>
      </form>

      <div className="grid gap-2 px-5 pb-5 pt-4 md:grid-cols-3">
        {PRESETS.map((p) => {
          const Icon = p.icon
          const active = activePreset === p.n
          return (
            <button
              key={p.n}
              type="button"
              disabled={busy}
              onClick={() => onPreset(p.n)}
              className={cn(
                'group rounded-xl border border-hairline bg-panel2 p-3.5 text-left transition hover:border-zinc-600 hover:bg-zinc-900 disabled:cursor-wait disabled:opacity-60',
                active && 'border-emerald-500/50 ring-2 ring-emerald-500/15',
              )}
            >
              <div className="flex items-start justify-between gap-2">
                <span className={cn('flex h-8 w-8 items-center justify-center rounded-lg border', p.iconCls)}>
                  <Icon className="h-4 w-4" />
                </span>
                <span className={cn('rounded-full border px-2 py-0.5 font-mono text-[9px] font-bold tracking-widest', p.tagCls)}>{p.tag}</span>
              </div>
              <div className="mt-2.5 text-[12.5px] font-semibold leading-snug text-zinc-100 group-hover:text-white">{p.title}</div>
              <div className="mt-1 text-[11.5px] leading-relaxed text-mut">{p.desc}</div>
            </button>
          )
        })}
      </div>
    </section>
  )
}
