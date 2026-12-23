import type { ReactNode } from 'react'
import type { Severity, Verdict } from '../lib/types'
import { cn } from '../lib/cn'

export function PanelTitle({ kicker, title, right }: { kicker: string; title: string; right?: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 border-b border-hairline px-4 py-3">
      <div className="min-w-0">
        <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-dim">{kicker}</div>
        <div className="mt-0.5 truncate text-[13px] font-semibold text-zinc-100">{title}</div>
      </div>
      {right}
    </div>
  )
}

export const severityStyles: Record<Severity, { dot: string; text: string; badge: string; label: string }> = {
  critical: { dot: 'bg-rose-500', text: 'text-rose-400', badge: 'border-rose-500/30 bg-rose-500/10 text-rose-300', label: 'CRITICAL' },
  high: { dot: 'bg-rose-400', text: 'text-rose-300', badge: 'border-rose-400/25 bg-rose-400/10 text-rose-200', label: 'HIGH' },
  medium: { dot: 'bg-amber-400', text: 'text-amber-300', badge: 'border-amber-400/25 bg-amber-400/10 text-amber-200', label: 'MEDIUM' },
  low: { dot: 'bg-zinc-400', text: 'text-zinc-300', badge: 'border-zinc-500/25 bg-zinc-500/10 text-zinc-300', label: 'LOW' },
  info: { dot: 'bg-sky-400', text: 'text-sky-300', badge: 'border-sky-400/25 bg-sky-400/10 text-sky-200', label: 'INFO' },
  pass: { dot: 'bg-emerald-400', text: 'text-emerald-300', badge: 'border-emerald-400/25 bg-emerald-400/10 text-emerald-200', label: 'PASS' },
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = severityStyles[severity]
  return (
    <span className={cn('inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider', s.badge)}>
      <span className={cn('h-1.5 w-1.5 rounded-full', s.dot)} />
      {s.label}
    </span>
  )
}

export const verdictStyles: Record<Verdict, { text: string; badge: string; ring: string }> = {
  Safe: { text: 'text-emerald-300', badge: 'border-emerald-400/30 bg-emerald-400/10 text-emerald-200', ring: '#10B981' },
  Caution: { text: 'text-amber-300', badge: 'border-amber-400/30 bg-amber-400/10 text-amber-200', ring: '#F59E0B' },
  Dangerous: { text: 'text-rose-300', badge: 'border-rose-500/35 bg-rose-500/10 text-rose-200', ring: '#F43F5E' },
}

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  return <span className={cn('inline-flex items-center rounded-full border px-2.5 py-1 font-mono text-[11px] font-bold tracking-wider uppercase', verdictStyles[verdict].badge)}>{verdict}</span>
}

export function KvRow({ label, children, mono = true }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 py-1.5">
      <span className="shrink-0 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-dim pt-0.5">{label}</span>
      <span className={cn('min-w-0 text-right text-[12px] text-zinc-200 break-all', mono && 'font-mono')}>{children}</span>
    </div>
  )
}
