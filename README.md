# GateKeep — Pre-Download File & Link Guard

A production-grade, dark-mode cybersecurity web app that interrogates a suspicious
download link or file **before you open it** — running 100% client-side in the
browser. Nothing you drop in is ever uploaded.

Built with **React + TypeScript + Tailwind CSS + JSZip**, with the heavy lifting
(SHA-256, magic-byte sniffing, archive unpacking) done in a **Web Worker**.

## Run it

```bash
npm install
npm run dev        # vite dev server on 0.0.0.0:5173
npm test           # 44 unit tests (magic bytes, typosquatting, archive & script scanning, URL/GitHub trust)
npm run build      # tsc + production build → dist/
npm run preview    # serve the production build
```

## What it does

### Dual input
- **Link Guard** — paste any download URL or GitHub Release link. Three one-click
  presets: a typosquatted fake installer URL, a disguised double-extension ZIP
  (generated in-browser with real JSZip bytes), and a verified GitHub release
  (`microsoft/vscode`).
- **File Guard** — drag-and-drop `.exe`, `.apk`, `.zip`, `.dmg`, scripts, etc.
  Files are read into memory and inspected locally — **never uploaded**.

### Real inspection engine (`src/lib/`)
| Module | What it proves |
|---|---|
| `hash.ts` | Real **SHA-256** via `crypto.subtle.digest` (copyable, VirusTotal-ready) |
| `magic.ts` | **Magic-byte** detection — PE `MZ`, ZIP/APK `PK`, ELF, Mach-O/fat, PDF, PNG/JPEG, RAR, 7z, GZIP, OLE/MSI, DMG `koly` trailer, shebang/text — plus extension-spoof verdicts and Shannon entropy |
| `archive.ts` | **JSZip unpacking in memory**: nested `.exe/.bat/.ps1/.vbs` payloads, double extensions, path traversal (`../`), zip-bomb ratio, APK detection via `AndroidManifest.xml`, embedded-script scanning |
| `scriptScan.ts` | Line-level patterns: `Invoke-Expression`, `DownloadString`, `curl \| sh`, `base64 -d`, encoded/hidden PowerShell, `certutil`/`mshta`/`rundll32`, Run-key & scheduled-task persistence, Defender/firewall tampering, Discord/Telegram webhook exfiltration, credential-store access |
| `typosquat.ts` | Punycode/homograph labels, **typosquatting** against 50+ top software brands (Levenshtein + confusable normalisation: `0→o`, `1→l`, `rn→m`…), raw-IP hosts, subdomain impersonation (`github.com.evil.io`), URL shorteners |
| `inspectUrl.ts` | Insecure HTTP, `@`-userinfo tricks, odd ports, direct-payload detection, and for `github.com/{owner}/{repo}/releases…` a **live GitHub API** lookup (repo age, stars, forks, license, archived state, release assets + digests) to score publisher trust |
| `scoring.ts` | Transparent 0–100 Trust Score: critical −38 · high −20 · medium −10 · low −4. Any critical (or 2+ highs) caps the verdict in the Dangerous band; installable binaries and unverifiable GitHub downloads are capped at Caution because bytes alone cannot prove publisher identity |

### 3-pane Security Inspector
- **Left — File/Archive Tree & Artifacts:** magic-byte type + signature hex, size,
  entropy meter, SHA-256 with copy button, and the unpacked archive tree with
  payload/script/double-extension flags (or the parsed URL + GitHub publisher card).
- **Center — Visual Threat Breakdown & Archive/Redirect Map:** every risk factor
  with severity badges and evidence, domain checks, embedded payload signatures
  with line excerpts, and the step-by-step redirect/publisher map.
- **Right — Safety Verdict:** 0–100 Trust Score ring (Safe / Caution / Dangerous),
  plain-English “Should I open this?”, interactive safe-sandbox checklist, and an
  optional **Bring-Your-Own-Key VirusTotal** SHA-256 lookup (key stored only in
  `localStorage`, sent only to virustotal.com; file contents never uploaded).

### Privacy model
- File analysis runs in a Web Worker (`src/workers/inspect.worker.ts`) with an
  automatic main-thread fallback; either way computation stays on-device.
- URL scans never fetch the target payload — only URL parsing and, for GitHub
  releases, public metadata from `api.github.com`.
- Scan history (names + scores only) and the optional VirusTotal key live in
  `localStorage`. Clear them any time from the UI.

## Tests

```bash
npm test
```

44 tests across `src/lib/magic.test.ts`, `src/lib/typosquat.test.ts`, and
`src/lib/inspect.test.ts` cover magic-byte detection, extension spoofing,
entropy, Levenshtein/confusable typosquatting, punycode/IP/subdomain tricks,
JSZip archive payload flagging, script patterns, SHA-256 known vectors, and
URL/GitHub scoring (with mocked GitHub API responses — no network needed).

## Deploy to Vercel

1. Vercel Dashboard → **Add New → Project** → import `Xodjayev-aa/GateKeep` → **Deploy**
   (settings are codified in `vercel.json`: Vite, `npm run build`, output `dist/`).
2. Production deploys track the `main` branch. Optionally rename the URL in
   Project → Settings → Domains (e.g. `gatekeep-guard.vercel.app`).

## `?url=` deep link + Chrome extension

Opening GateKeep with `?url=<encoded URL>` (e.g.
`https://gatekeep-guard.vercel.app/?url=https%3A%2F%2F…%2Fsetup.exe`) makes the
app prefill the Link Guard, show a "from GateKeep Chrome extension" badge,
auto-run the URL inspector on load, then scrub the parameter from the address
bar. Parsing lives in `extractUrlParam()` (`src/lib/inspectUrl.ts`), which
rejects `blob:`/`data:`/`javascript:` etc.

The lightweight MV3 extension in [`extension/`](extension/README.md)
(`manifest.json`, `background.js`, `popup.html`) hooks
`chrome.downloads.onCreated`: risky downloads (`.exe/.apk/.zip/.dmg/.msi/.bat/.ps1/.sh`…)
open `GATEKEEP_URL/?url=<download URL>` in a new tab for an automatic verdict.
Set `GATEKEEP_URL` in `extension/background.js` to your deployed origin, then
load the folder unpacked via `chrome://extensions` → Developer mode → Load unpacked.

## Honest limits

GateKeep is a heuristic pre-flight check, not an antivirus. A Safe score means
"no red flags found in local inspection", not "guaranteed clean". For anything
still suspicious: sandbox it, or look the hash up on VirusTotal.
