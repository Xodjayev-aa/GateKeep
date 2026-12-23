// GateKeep — Pre-Download File & Link Guard (Chrome extension, Manifest V3)
//
// When Chrome starts a download of a risky file type, this opens the live
// GateKeep web app with the download URL in ?url= — the app reads that
// parameter on page load and automatically runs its URL inspector, so you
// get a Safe / Caution / Dangerous verdict before opening the file.
//
// IMPORTANT: set GATEKEEP_URL to your deployed GateKeep origin (no trailing
// slash). The default below is the production https://gatekeep-guard.vercel.app
// deployment. If your Vercel URL differs, change this one line (and the link
// in popup.html), then reload the unpacked extension.

const GATEKEEP_URL = "https://gatekeep-guard.vercel.app";

// Risky payload extensions. Covers the URL path and the target filename
// (some servers use extensionless URLs that redirect to a named file).
const RISKY_EXT = /\.(exe|msi|apk|dmg|pkg|zip|rar|7z|bat|cmd|ps1|vbs|js|sh|scr|jar)(\?|#|$)/i;

chrome.downloads.onCreated.addListener((item) => {
  const targetUrl = item.finalUrl || item.url || "";
  const filename = item.filename || "";

  // Never intercept blob:/data: URLs or anything that isn't plain web.
  if (!targetUrl || targetUrl.startsWith("blob:") || targetUrl.startsWith("data:")) return;
  if (!/^https?:\/\//i.test(targetUrl)) return;

  const risky = RISKY_EXT.test(targetUrl) || RISKY_EXT.test(filename);
  if (!risky) return;

  // Don't loop on GateKeep's own tabs.
  if (targetUrl.startsWith(GATEKEEP_URL)) return;

  chrome.tabs.create({
    url: `${GATEKEEP_URL}/?url=${encodeURIComponent(targetUrl)}`,
  });
});
