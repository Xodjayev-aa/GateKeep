import type { Finding, Verdict } from './types'

const DEDUCT: Record<string, number> = {
  critical: 38,
  high: 20,
  medium: 10,
  low: 4,
  info: 0,
  pass: 0,
}

export function computeScore(findings: Finding[]): number {
  let score = 100
  for (const f of findings) score -= DEDUCT[f.severity] ?? 0
  score = Math.max(0, Math.min(100, score))
  // Any critical finding caps the score in the Dangerous band.
  const highCount = findings.filter((f) => f.severity === 'high').length
  if (findings.some((f) => f.severity === 'critical')) score = Math.min(score, 39)
  else if (highCount >= 2) score = Math.min(score, 44)
  else if (highCount === 1) score = Math.min(score, 64)
  return score
}

export function verdictForScore(score: number): Verdict {
  if (score >= 75) return 'Safe'
  if (score >= 45) return 'Caution'
  return 'Dangerous'
}

export function recommendationFor(verdict: Verdict, topFinding?: Finding, context?: string): string {
  const ctx = context ? ` ${context}` : ''
  if (verdict === 'Safe') {
    return `This looks safe to open on your own machine. No high-risk signals were found in local inspection.${ctx} Still, download only from the publisher's official site, and confirm the SHA-256 hash above matches what the publisher publishes.${topFinding?.severity === 'pass' ? '' : ''}`
  }
  if (verdict === 'Caution') {
    const kicker = topFinding ? ` Main concern: ${topFinding.title}.` : ''
    return `Pause before opening this. It isn't clearly malicious, but it has risk signals${kicker}${ctx} Open it only inside an isolated sandbox / VM with networking off, run the VirusTotal hash lookup on the right, and verify the source through a channel you already trust (type the vendor's domain yourself — don't follow the link you were sent).`
  }
  const kicker = topFinding ? ` Strongest signal: ${topFinding.title}.` : ''
  return `Do not open this on your real machine.${kicker}${ctx} Treat it as hostile until proven otherwise: delete the download, warn whoever sent it, and — if you must analyse it — use a disposable sandbox VM with no network, no shared folders, and a fresh snapshot you'll revert afterwards.`
}

export function sandboxStepsFor(verdict: Verdict, isUrl: boolean): string[] {
  if (verdict === 'Dangerous') {
    return [
      'Do NOT double-click / execute it on your host machine.',
      'Quarantine the file: move it to a dedicated folder, rename .exe → .bin so it cannot be launched by accident.',
      'Run the VirusTotal SHA-256 lookup (right pane) and search the hash — never upload the file itself to a public scanner if it may contain private data.',
      'If analysis is required: disposable VM, host-only/no network, snapshots on, shared clipboard & folders OFF.',
      'After detonating, revert the VM snapshot and delete all copies.',
      isUrl ? 'Report the URL to your IT/security team and the impersonated vendor.' : 'Warn the sender through a separate trusted channel; check other recipients.',
    ]
  }
  if (verdict === 'Caution') {
    return [
      'Verify the publisher via a domain you type manually (not the supplied link).',
      'Cross-check the SHA-256 on the left against the publisher\u2019s published checksum.',
      isUrl ? 'Hover/copy the real destination before clicking; avoid URL shorteners and IP-literal hosts.' : 'Scan the script/archive contents (centre pane) before running anything inside it.',
      'First open: sandbox or VM with networking disabled, snapshot taken.',
      'Run the VirusTotal hash lookup; re-scan after any change to the file.',
    ]
  }
  return [
    'Confirm the SHA-256 matches the publisher\u2019s official checksum page.',
    isUrl ? 'Keep the URL in your bookmarks only from the vendor\u2019s homepage — re-type domains for future updates.' : 'Standard practice: keep Windows/macOS real-time protection on and update definitions first.',
    'If anything behaves unexpectedly (pop-ups, new processes, password prompts), disconnect the network and scan.',
    'Optional: run the VirusTotal hash lookup for a second opinion from 70+ engines.',
  ]
}
