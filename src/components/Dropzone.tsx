import { useRef, useState } from 'react'
import { FileUp, Lock, FileCode2 } from 'lucide-react'
import { cn } from '../lib/cn'

interface Props {
  busy: boolean
  onFile: (file: File) => void
  onSampleScript: () => void
}

export default function Dropzone({ busy, onFile, onSampleScript }: Props) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [dragging, setDragging] = useState(false)
  const [lastName, setLastName] = useState<string | null>(null)

  const handleFiles = (files: FileList | null) => {
    const f = files?.[0]
    if (!f || busy) return
    setLastName(f.name)
    onFile(f)
  }

  return (
    <section className="min-w-0 rounded-2xl border border-hairline bg-panel">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-5 py-3.5">
        <div>
          <div className="font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-dim">Option B · You have a file</div>
          <h2 className="mt-0.5 text-sm font-semibold text-zinc-100">Check a file you already downloaded</h2>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-hairline bg-obsidian px-2.5 py-1 font-mono text-[10px] font-semibold text-mut">
          <Lock className="h-3 w-3 text-emerald-400" />
          NEVER UPLOADED · WEB WORKER
        </span>
      </div>

      <div className="px-5 py-4">
        <div
          role="button"
          tabIndex={0}
          aria-label="Drop a file to inspect locally"
          onClick={() => !busy && inputRef.current?.click()}
          onKeyDown={(e) => {
            if ((e.key === 'Enter' || e.key === ' ') && !busy) inputRef.current?.click()
          }}
          onDragEnter={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragOver={(e) => {
            e.preventDefault()
            setDragging(true)
          }}
          onDragLeave={(e) => {
            e.preventDefault()
            if (!e.currentTarget.contains(e.relatedTarget as Node)) setDragging(false)
          }}
          onDrop={(e) => {
            e.preventDefault()
            setDragging(false)
            handleFiles(e.dataTransfer.files)
          }}
          className={cn(
            'group flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-6 py-9 text-center outline-none transition',
            dragging
              ? 'border-emerald-400 bg-emerald-400/[0.06] ring-4 ring-emerald-400/10'
              : 'border-zinc-700 bg-obsidian hover:border-zinc-500 focus:border-emerald-500/60',
            busy && 'cursor-wait opacity-70',
          )}
        >
          <input
            ref={inputRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              handleFiles(e.target.files)
              e.target.value = ''
            }}
          />
          <span className={cn('flex h-12 w-12 items-center justify-center rounded-2xl border transition', dragging ? 'border-emerald-400/40 bg-emerald-400/10 text-emerald-300' : 'border-hairline bg-panel text-zinc-300 group-hover:text-white')}>
            <FileUp className={cn('h-5 w-5', dragging && 'animate-bounce')} />
          </span>
          <div className="mt-3 font-mono text-[12px] font-bold tracking-[0.14em] text-zinc-100">
            {dragging ? 'RELEASE TO CHECK IT HERE' : 'DROP .EXE, .APK, .ZIP, .DMG OR A SCRIPT HERE'}
          </div>
          <div className="mt-1.5 max-w-xl text-[12px] leading-relaxed text-dim">
            It is checked entirely in your browser and <span className="font-semibold text-zinc-200">never uploaded</span>.
            We compute its fingerprint, verify its real type (catches .exe files renamed to .png), unpack archives
            to reveal hidden files, and read scripts for dangerous commands.
          </div>
          <div className="mt-3 font-mono text-[11px] text-mut">
            {lastName ? <>Last file: <span className="text-zinc-200">{lastName}</span> · click to scan another</> : 'Click to browse, or drag &amp; drop'}
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={onSampleScript}
            className="inline-flex items-center gap-2 rounded-lg border border-hairline bg-panel2 px-3 py-1.5 font-mono text-[11px] font-semibold text-zinc-200 transition hover:border-amber-400/40 hover:text-amber-200 disabled:opacity-50"
          >
            <FileCode2 className="h-3.5 w-3.5 text-amber-300" />
            No file handy? Try a sample malicious script
          </button>
          <span className="text-[11px] text-dim">Generated &amp; scanned locally — same engine as a real dropped file.</span>
        </div>
      </div>
    </section>
  )
}
