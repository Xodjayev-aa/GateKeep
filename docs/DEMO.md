# GateKeep — 2-Minute Demo Script (ForgeHack)

Live app: **https://gatekeep-guard.vercel.app**
Goal: prove four things in 2 minutes — (1) it catches fakes, (2) it trusts the
real thing, (3) your files never leave the browser, (4) the AI is a *trained
model that runs on-device*, not a wrapper around someone else's API.

## Before you present (60-second setup)

1. Open the live demo in Chrome (desktop, full screen, zoom 100%).
2. Pre-load the Chrome extension: `chrome://extensions` → Developer mode →
   **Load unpacked** → select the repo's `extension/` folder. Pin it.
3. Prepare one real file to drop: any small `.zip` or installer you already have
   (or use the built-in sample script — zero prep needed).
4. Optional: paste your free VirusTotal API key into the right pane once, so
   the lookup works live. If you skip this, use the "No key? Open this
   fingerprint on VirusTotal.com" button — it works without a key.
5. Optional, for the AI beat: have an OpenAI-compatible key ready (or run
   `ollama serve` with `OLLAMA_ORIGINS="*"` and set the base URL to
   `http://localhost:11434/v1` — no key needed). The **local ML model needs
   neither** — it runs on every scan with zero configuration.
6. Kill notifications / close other tabs. Open this file on a second screen.

## The script

### 0:00–0:20 — The problem (say this)

> "Every day people download installers and zips from links they didn't
> generate — Telegram, email, random sites. Antivirus runs *after* you open
> the file. GateKeep interrogates it *before* — and it does it 100% in your
> browser. Nothing is uploaded."

### 0:20–0:55 — Preset 1: the fake installer link (rules **and** ML agree)

Tap **Preset 1: Typosquatted Fake Installer URL**.

Say: *"This looks like microsoft.com. It isn't — it's `micros0ft.com` with a
zero. GateKeep flags the typosquat, and the verdict banner says it up top:
Dangerous, before any download happens."*

Point at: verdict banner → "Typosquatted domain impersonating microsoft.com"
in the middle pane → domain checks showing registrable domain != Microsoft.

Then point at the **"On-device ML model" card** in the middle pane:

> *"And this isn't just rules. GateKeep-URL-Net — a logistic model I trained
> offline on 340,000 real phishing and benign URLs — runs right here in the
> tab and independently scores this link **94.6% malicious**. The bars are the
> exact per-feature contributions: they sum to the model's logit. No API call,
> no server — the weights are 9 KB in the repo."*

### 0:50–1:20 — Preset 2: the disguised zip (your strongest moment)

Tap **Preset 2: Disguised Double-Extension ZIP**.

Say: *"This zip was generated right here in the browser a second ago — watch
GateKeep unpack it in memory. Inside: a fake boarding pass `.pdf.exe` and a
script `photo.jpg.vbs` running encoded PowerShell and pointing at a Discord
webhook. The left pane shows the unpacked tree; the middle pane shows the
exact suspicious commands with line numbers."*

Point at: left pane unpacked tree (red payloads) → middle pane script
signatures → verdict Dangerous.

### 1:20–1:45 — Preset 3: the real GitHub release

Tap **Preset 3: Verified Open-Source GitHub Release**.

Say: *"Same engine, opposite result. This is microsoft/vscode on the real
github.com. GateKeep asked GitHub live: repo age, stars, forks, license,
release info — that's the publisher card on the left. Verdict: Safe. The ML
model independently reads it as benign — **9% malicious** — and even adds a
green pass finding. And notice — GateKeep never downloaded the payload. It
watched the publisher, not the file."*

(If GitHub is rate-limited, the verdict says Caution with "could not verify" —
that's the honest fallback working as designed; pivot to Preset 1.)

### 1:45–2:00 — The extension + privacy close

Trigger any `.exe` download (or show the pinned popup): a GateKeep tab opens
with `?url=` and the scan already running.

Close with: *"Files are hashed and unpacked in a Web Worker on this device.
You can verify privacy yourself — drop any file and watch nothing upload.
The ML model ships as weights in the repo — it never phones home either.
GateKeep doesn't say '100% safe' — it shows its evidence and caps unknown
binaries at Caution until their fingerprint matches the publisher. That's
the honest way to build trust."*

(If you have an LLM key or local Ollama configured: press **Run AI deep
analysis** in the right pane and show the natural-language second opinion —
stress that it only sends the indicator summary, only when pressed, only to
the endpoint you set.)

## If something goes wrong (fallbacks)

| Problem | Fallback |
|---|---|
| No internet / GitHub down | Presets 1 & 2 are fully offline. Re-run those; skip 3. |
| GitHub rate limit (60/hr/IP) | Results are cached 10 min in-session. If still limited, Preset 3 shows Caution + "could not verify" — narrate the honest-fallback design. |
| VirusTotal needs a key | Use **"Open this fingerprint on VirusTotal.com"** button (no key needed to view a known hash). |
| Extension won't load | Show `extension/README.md`; the 3 files are tiny and displayed in the repo. |
| A scan looks wrong | Open the middle pane — every claim shows its evidence (signature bytes, line excerpts, domain math). |

## Judge Q&A cheat sheet

- **"Is anything uploaded?"** No. File analysis runs in a Web Worker on-device;
  the app never downloads the target URL. Only outbound calls: GitHub public
  metadata (release links) and VirusTotal *hash-only* lookup if you add a key.
- **"How is the score computed?"** Transparent deductions (critical −38,
  high −20, medium −10, low −4) with caps: any critical ⇒ Dangerous; unknown
  binaries and unverifiable GitHub downloads ⇒ at most Caution.
- **"Why not just use VirusTotal?"** VT needs uploads/keys and answers after
  the fact. GateKeep verifies type/spoofing/archives/scripts instantly and
  privately, then *optionally* cross-checks the hash with VT.
- **"What can it miss?"** Encrypted/novel malware and logic bombs — stated in
  the UI footer. GateKeep is a pre-flight check, not an antivirus replacement.
- **"Is the AI real or a thin wrapper?"** Real, in the ML sense: `ml/train.py`
  trains a logistic-regression classifier on a 340k-URL public corpus
  (PhishTank/OpenPhish vs Alexa/Common Crawl, MIT-licensed), evaluated
  group-disjoint by domain — **AUC 0.9595** on 68,099 unseen real URLs and
  **0.9760 on an independent 10k holdout** from a different collection. The
  exported weights are committed (`src/lib/ml/url_model.json`, ~9 KB) and
  inferred **in the browser in <1 ms**. There is also an optional BYOK LLM
  layer for natural-language analysis, but the always-on core is a model we
  trained ourselves. Model card with metrics and caveats: `ml/README.md`.
- **"Why logistic regression and not a neural net?"** Two reasons: exact
  explainability (contributions sum to the logit — that's what the ML card
  shows) and calibration on the URLs people actually paste. We trained random
  forest and gradient boosting too — they score higher in-domain (AUC 0.984)
  but call `accounts.google.com/signin` ~100% malicious by overfitting crawl
  artefacts. The comparison lives in `ml/metrics.json`.
- **"What about overfitting / cheating the test?"** The split is
  group-disjoint by registrable domain; the 10k holdout was never touched in
  training or model selection; and the two training-only augmentations (5k
  synthetic typosquat downloads + 4k benign hard-negatives) are disclosed in
  the model card — test and holdout stay 100% real URLs.
- **"What's real vs demo?"** Everything: SHA-256 via WebCrypto, magic-byte
  parsing, JSZip unpacking of the actual bytes, line-level script patterns,
  live GitHub API, and on-device ML inference with Python↔TS parity tests.
  84 unit tests (`npm test`).

## Screenshots for your submission

Capture at 1440×900 from the live demo (45 seconds):
1. Preset 2 result — verdict banner + unpacked tree (hero shot)
2. Preset 1 middle pane — the **On-device ML model card** with the
   contribution bars at ~95% malicious (the AI evidence shot)
3. Preset 3 result — GitHub publisher card + Safe verdict (ML pass finding visible)
4. Extension popup next to a download interception

Save them as `docs/screenshots/*.png` and link them from the README's top
section before submitting.
