import type { ScriptFinding, Severity } from './types'

interface Pattern {
  id: string
  label: string
  regex: RegExp
  severity: Severity
  detail: string
}

const PATTERNS: Pattern[] = [
  { id: 'iex', label: 'Invoke-Expression / IEX (dynamic code execution)', regex: /\b(Invoke-Expression|IEX)\b/i, severity: 'high', detail: 'Executes an arbitrary string as code — a classic loader/dropper primitive.' },
  { id: 'downloadstring', label: 'Remote code download (DownloadString)', regex: /DownloadString|DownloadData|Net\.WebClient|WebRequest|HttpClient/i, severity: 'high', detail: 'Downloads content from the network at runtime, often straight into execution.' },
  { id: 'curl-sh', label: 'curl/wget piped to shell', regex: /(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(sh|bash|zsh|powershell|pwsh)\b/i, severity: 'critical', detail: 'Pipes a remote script directly into a shell — unverified remote code execution.' },
  { id: 'powershell-enc', label: 'Encoded PowerShell (-EncodedCommand / -enc)', regex: /powershell(\.exe)?\b[^\n]*-(EncodedCommand|enc|EncodedCommand)\b/i, severity: 'high', detail: 'Base64-encoded PowerShell command — hides the real payload from readers and simple AV.' },
  { id: 'powershell-hidden', label: 'Hidden / non-interactive PowerShell window', regex: /powershell(\.exe)?\b[^\n]*-(WindowStyle\s+Hidden|w\s+hidden|NoProfile|NonInteractive)/i, severity: 'medium', detail: 'Runs PowerShell invisibly — legitimate installers rarely need this.' },
  { id: 'base64-decode', label: 'Base64 decode-and-execute path', regex: /base64\s+(-d|--decode)|FromBase64String|Convert::FromBase64|-decode\b/i, severity: 'high', detail: 'Decodes Base64 — frequently used to smuggle the next-stage payload.' },
  { id: 'certutil', label: 'certutil download cradle', regex: /\bcertutil\b[^\n]*(-urlcache|decode)/i, severity: 'high', detail: 'certutil is abused to download files and decode payloads, bypassing some controls.' },
  { id: 'bitsadmin', label: 'BITSAdmin transfer abuse', regex: /\bbitsadmin\b/i, severity: 'medium', detail: 'Background Intelligent Transfer abused as a stealthy download channel.' },
  { id: 'mshta', label: 'mshta.exe remote script hosting', regex: /\bmshta\b/i, severity: 'high', detail: 'mshta executes remote/local scripts and is a well-known malware lolbin.' },
  { id: 'rundll32', label: 'rundll32 execution', regex: /\brundll32\b/i, severity: 'medium', detail: 'rundll32 can load and run arbitrary code from DLLs.' },
  { id: 'reg-persistence', label: 'Registry Run-key persistence', regex: /reg\s+add[^\n]*(\\Run|\\RunOnce)|HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|CurrentVersion\\RunOnce/i, severity: 'high', detail: 'Writes an autostart entry so the payload survives reboot.' },
  { id: 'schtasks', label: 'Scheduled-task persistence', regex: /\bschtasks\b|Register-ScheduledTask/i, severity: 'medium', detail: 'Creates a scheduled task — a common persistence mechanism.' },
  { id: 'startup-folder', label: 'Startup-folder drop', regex: /Startup\\|AppData\\Roaming\\Microsoft\\Windows\\Start Menu/i, severity: 'medium', detail: 'Drops itself into a login autostart location.' },
  { id: 'eval', label: 'eval() dynamic execution', regex: /\beval\s*\(/i, severity: 'medium', detail: 'eval() executes a string as code — obfuscation-friendly loader pattern.' },
  { id: 'shell-true', label: 'shell spawn from script interpreter', regex: /child_process|execSync|os\.system\s*\(|subprocess\.(call|Popen|run)|WScript\.Shell|ShellExecute/i, severity: 'medium', detail: 'Spawns an OS shell/process from within a script.' },
  { id: 'webhook-discord', label: 'Discord webhook exfiltration URL', regex: /discord(app)?\.com\/api\/webhooks\//i, severity: 'critical', detail: 'Discord webhooks are a favourite free channel for stealing browser/credential data.' },
  { id: 'webhook-telegram', label: 'Telegram bot exfiltration API', regex: /api\.telegram\.org\/bot/i, severity: 'critical', detail: 'Telegram Bot API is widely abused for stolen-data exfiltration.' },
  { id: 'webhook-generic', label: 'Request-bin / pastebin exfil pattern', regex: /webhook\.site|requestbin|pastebin\.com|ngrok\.io|serveo\.net/i, severity: 'high', detail: 'Points at a throwaway relay/paste service commonly used for C2 or data theft.' },
  { id: 'cred-access', label: 'Credential-store access pattern', regex: /Login Data|Cookies\\|Web Data|logins\.json|key4\.db|vault-data|sam\b|SYSTEM\\CurrentControlSet\\Control\/Lsa/i, severity: 'critical', detail: 'References browser credential stores or LSASS/SAM material — credential-theft behaviour.' },
  { id: 'mimikatz', label: 'Credential-dumping tooling reference', regex: /mimikatz|sekurlsa|lsass.*dump|procdump.*lsass/i, severity: 'critical', detail: 'References LSASS credential dumping (Mimikatz-class tooling).' },
  { id: 'defender-disable', label: 'Security-product tampering', regex: /Set-MpPreference[^\n]*DisableRealtimeMonitoring|Add-MpPreference[^\n]*Exclusion|DisableAntiSpyware|fDisableAntiSpyware/i, severity: 'critical', detail: 'Attempts to disable Defender real-time protection or add AV exclusions.' },
  { id: 'firewall-disable', label: 'Firewall tampering pattern', regex: /netsh\s+advfirewall[^\n]*state\s+(off|disable)|Set-NetFirewallProfile[^\n]*Enabled\s+False/i, severity: 'high', detail: 'Turns off the Windows firewall.' },
  { id: 'hidden-window-vbs', label: 'Hidden window execution (VBS/JS)', regex: /\.Run\b[^\n]*,\s*0\b|WindowStyle\s*=\s*0|CreateObject\(\s*["']WScript\.Shell["']\s*\)[^\n]*\.Run/i, severity: 'medium', detail: 'Launches a process with a hidden window (style 0).' },
  { id: 'chmod-x-remote', label: 'chmod +x on downloaded file', regex: /chmod\s+\+x/i, severity: 'low', detail: 'Marks a downloaded file executable — worth confirming provenance.' },
  { id: 'rm-rf', label: 'Destructive delete (rm -rf)', regex: /\brm\s+-rf\b/i, severity: 'medium', detail: 'Recursive force-delete — check paths carefully before running.' },
]

const URL_RE = /https?:\/\/[^\s"'`<>\])}]+/gi

export function scanScriptText(text: string, source: string): ScriptFinding[] {
  const findings: ScriptFinding[] = []
  const lines = text.split(/\r?\n/)
  const seen = new Set<string>()

  for (const p of PATTERNS) {
    // find first matching line per pattern (plus keep excerpts tight)
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      if (p.regex.test(line)) {
        const key = `${p.id}:${i + 1}`
        if (!seen.has(key)) {
          seen.add(key)
          findings.push({
            patternId: p.id,
            label: p.label,
            severity: p.severity,
            line: i + 1,
            excerpt: line.trim().slice(0, 220),
            detail: p.detail,
            source,
          })
        }
        break // one finding per pattern per file (first occurrence)
      }
    }
  }

  // Embedded URLs that reach known exfil / paste / IP-literal hosts
  const urls = text.match(URL_RE) ?? []
  for (const rawUrl of urls.slice(0, 40)) {
    let host = ''
    try {
      host = new URL(rawUrl).hostname.toLowerCase()
    } catch {
      continue
    }
    const isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')
    const isRelay = /(webhook\.site|requestbin|ngrok|serveo|trycloudflare|localtunnel)/i.test(host)
    if (isIP || isRelay) {
      const already = findings.some((f) => f.excerpt.includes(rawUrl.slice(0, 60)))
      if (!already) {
        findings.push({
          patternId: 'embedded-url',
          label: isIP ? 'Embedded IP-literal URL' : 'Embedded relay/tunnel URL',
          severity: isIP ? 'medium' : 'high',
          line: Math.max(1, text.slice(0, text.indexOf(rawUrl)).split('\n').length),
          excerpt: rawUrl.slice(0, 220),
          detail: isIP
            ? 'Script contacts a raw IP address, bypassing DNS/domain reputation.'
            : 'Script contacts a temporary tunnel/relay host frequently used for C2.',
          source,
        })
      }
    }
  }

  const order: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4, pass: 5 }
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.line - b.line)
  return findings
}

export function looksLikeText(bytes: Uint8Array): boolean {
  if (bytes.length === 0) return false
  const n = Math.min(bytes.length, 8192)
  let nul = 0
  for (let i = 0; i < n; i++) if (bytes[i] === 0) nul++
  return nul === 0
}

export function decodeText(bytes: Uint8Array, cap = 2 * 1024 * 1024): string {
  const slice = bytes.length > cap ? bytes.slice(0, cap) : bytes
  return new TextDecoder('utf-8', { fatal: false }).decode(slice)
}
