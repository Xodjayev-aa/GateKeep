# GateKeep Chrome Extension (Manifest V3)

Intercepts risky downloads (`.exe`, `.msi`, `.apk`, `.dmg`, `.pkg`, `.zip`,
`.rar`, `.7z`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js`, `.sh`, `.scr`, `.jar`)
and opens your live GateKeep web app at `?url=<download URL>`. The web app
reads the `?url=` parameter on page load and automatically runs the URL
inspector — typosquat/homograph checks, raw-IP & HTTP detection, and live
GitHub publisher trust — so you get a Safe / Caution / Dangerous verdict
before opening the file.

## Files

| File | Role |
|---|---|
| `manifest.json` | MV3 manifest: `downloads` + `activeTab` permissions, service worker, toolbar popup |
| `background.js` | Listens to `chrome.downloads.onCreated`; opens `GATEKEEP_URL/?url=…` in a new tab for risky downloads |
| `popup.html` | Toolbar popup linking to the full scanner |
| `icon16/32/48/128.png` | Emerald shield toolbar/app icons |

## Install (unpacked)

1. Deploy GateKeep first (see the root README — Vercel: import the repo, or
   `vercel --prod`). Note your production URL, e.g.
   `https://gatekeep-guard.vercel.app`.
2. In `background.js`, set `GATEKEEP_URL` to that origin (no trailing slash).
   Keep the link in `popup.html` in sync.
3. Open `chrome://extensions`, enable **Developer mode** (top-right).
4. Click **Load unpacked** and select this `extension/` folder.
5. Pin **GateKeep** in the toolbar. Trigger any `.exe`/`.zip` download —
   a GateKeep tab opens with the verdict already computed.

## Flow

```
Chrome download starts (.exe/.zip/…)
  → background.js (onCreated) opens  https://gatekeep-guard.vercel.app/?url=<encoded download URL>
  → GateKeep web app: extractUrlParam() reads ?url= on load, scrubs it from
    the address bar, and auto-runs the URL inspector
  → Verdict in the 3-pane inspector; drop the downloaded file in too for
    SHA-256 + magic-byte + archive inspection before opening it
```

## Honest limitations

- The extension **opens the scanner tab**; Chrome's download itself continues
  in the background. Until you see a Safe verdict, pause or cancel the
  download in Chrome's download bar — don't open the file yet.
- `blob:`/`data:` downloads (e.g. generated in-page) can't be URL-inspected;
  drop those files into GateKeep manually instead.
- After a Dangerous verdict: cancel/delete the download, and warn whoever
  sent you the link.
