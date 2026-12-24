import type { Finding, GithubMeta, RedirectStep, UrlReport, DomainCheck } from './types'
import { analyzeHostname, URL_SHORTENERS } from './typosquat'
import { computeScore, verdictForScore, recommendationFor, sandboxStepsFor } from './scoring'
import { assessUrl } from './ml/model'

let counter = 0
function uid() {
  counter++
  return `url-${Date.now()}-${counter}`
}

// In-memory cache for GitHub metadata (10 min). Repeated scans of the same
// repo during a demo/session reuse the first result instead of burning the
// unauthenticated GitHub API allowance (60 req/hr per IP).
const GH_CACHE_TTL_MS = 10 * 60 * 1000
const ghCache = new Map<string, { at: number; meta: GithubMeta }>()

export function clearGithubCache(): void {
  ghCache.clear()
}

const DOWNLOAD_EXTS = new Set(['.exe', '.msi', '.dmg', '.pkg', '.apk', '.ipa', '.zip', '.rar', '.7z', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.sh', '.jar', '.bin', '.deb', '.rpm', '.appimage'])

/**
 * Reads the `?url=` deep-link parameter (sent by the GateKeep Chrome extension
 * and by shared links). Returns null for missing/empty values and for
 * non-web schemes (blob:, data:, chrome:, javascript:, file:) which must
 * never be auto-inspected.
 */
export function extractUrlParam(search: string): string | null {
  try {
    const params = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search)
    const raw = params.get('url')?.trim()
    if (!raw) return null
    if (/^(blob|data|chrome|chrome-extension|javascript|file|about):/i.test(raw)) return null
    return raw
  } catch {
    return null
  }
}

export function parseUrlInput(raw: string): URL {
  const trimmed = raw.trim()
  if (!trimmed) throw new Error('Paste a download URL first.')
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`
  try {
    return new URL(withScheme)
  } catch {
    throw new Error('That doesn\u2019t look like a valid URL. Check for spaces or a missing domain.')
  }
}

export function parseGithubRelease(url: URL): { owner: string; repo: string; tag: string | null } | null {
  if (url.hostname.toLowerCase() !== 'github.com') return null
  const parts = url.pathname.split('/').filter(Boolean)
  // /{owner}/{repo}/releases[/tag/{tag}]  or  /{owner}/{repo}/releases/download/{tag}/{asset}
  if (parts.length >= 3 && parts[2] === 'releases') {
    const tag = parts[3] === 'tag' && parts[4] ? decodeURIComponent(parts[4]) : parts[3] === 'download' && parts[4] ? decodeURIComponent(parts[4]) : null
    return { owner: decodeURIComponent(parts[0]), repo: decodeURIComponent(parts[1]), tag }
  }
  return null
}

async function fetchJson(url: string, timeoutMs = 9000): Promise<{ status: number; body: unknown }> {
  const ctrl = new AbortController()
  const t = setTimeout(() => ctrl.abort(), timeoutMs)
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'GateKeep-ClientGuard' },
    })
    const body = await res.json().catch(() => null)
    return { status: res.status, body }
  } finally {
    clearTimeout(t)
  }
}

export async function fetchGithubMeta(owner: string, repo: string, tag: string | null): Promise<GithubMeta> {
  const cacheKey = `${owner.toLowerCase()}/${repo.toLowerCase()}@${tag ?? 'latest'}`
  const hit = ghCache.get(cacheKey)
  if (hit && Date.now() - hit.at < GH_CACHE_TTL_MS) return hit.meta

  const repoRes = await fetchJson(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`)
  if (repoRes.status === 404) throw new Error(`GitHub repo ${owner}/${repo} was not found (404).`)
  if (repoRes.status === 403) throw new Error('GitHub API rate limit reached (403). Wait a minute and re-scan — domain trust still applies.')
  if (repoRes.status !== 200) throw new Error(`GitHub API returned ${repoRes.status}.`)
  const r = repoRes.body as Record<string, unknown>
  const createdAt = String(r.created_at ?? '')
  const ageDays = createdAt ? Math.max(0, Math.floor((Date.now() - new Date(createdAt).getTime()) / 86400000)) : 0

  let release: GithubMeta['release'] = null
  try {
    const relUrl = tag
      ? `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/tags/${encodeURIComponent(tag)}`
      : `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/latest`
    const relRes = await fetchJson(relUrl)
    if (relRes.status === 200 && relRes.body) {
      const rel = relRes.body as Record<string, unknown>
      const assetsRaw = (Array.isArray(rel.assets) ? rel.assets : []) as Record<string, unknown>[]
      release = {
        tag: String(rel.tag_name ?? tag ?? ''),
        name: String(rel.name ?? rel.tag_name ?? 'Release'),
        publishedAt: String(rel.published_at ?? ''),
        prerelease: Boolean(rel.prerelease),
        isDraft: Boolean(rel.draft),
        htmlUrl: String(rel.html_url ?? ''),
        assets: assetsRaw.map((a) => ({
          name: String(a.name ?? ''),
          size: Number(a.size ?? 0),
          downloadCount: Number(a.download_count ?? 0),
          digest: typeof a.digest === 'string' ? a.digest : null,
        })),
      }
    }
  } catch {
    release = null
  }

  const meta: GithubMeta = {
    owner,
    repo,
    fullName: String(r.full_name ?? `${owner}/${repo}`),
    description: typeof r.description === 'string' ? r.description : null,
    htmlUrl: String(r.html_url ?? `https://github.com/${owner}/${repo}`),
    homepage: typeof r.homepage === 'string' && r.homepage ? r.homepage : null,
    createdAt,
    ageDays,
    stars: Number(r.stargazers_count ?? 0),
    forks: Number(r.forks_count ?? 0),
    watchers: Number(r.watchers_count ?? 0),
    openIssues: Number(r.open_issues_count ?? 0),
    license: (r.license as { spdx_id?: string } | null)?.spdx_id ?? null,
    archived: Boolean(r.archived),
    defaultBranch: String(r.default_branch ?? 'main'),
    release,
  }
  ghCache.set(cacheKey, { at: Date.now(), meta })
  return meta
}

export async function inspectUrl(rawInput: string, source: 'local' | 'preset' = 'local'): Promise<UrlReport> {
  const url = parseUrlInput(rawInput)
  const hostname = url.hostname.toLowerCase()
  const domain = analyzeHostname(hostname)
  const findings: Finding[] = []
  const checks: DomainCheck[] = []

  const fileNameRaw = url.pathname.split('/').filter(Boolean).pop() ?? null
  let fileName: string | null = null
  let downloadExtension: string | null = null
  if (fileNameRaw) {
    try {
      fileName = decodeURIComponent(fileNameRaw)
    } catch {
      fileName = fileNameRaw
    }
    const dot = fileName.lastIndexOf('.')
    if (dot > 0) {
      const e = fileName.slice(dot).toLowerCase()
      if (DOWNLOAD_EXTS.has(e)) downloadExtension = e
    }
  }

  // ---- Protocol ----
  if (url.protocol === 'https:') {
    checks.push({ id: 'https', label: 'HTTPS encrypted', status: 'pass', detail: 'Traffic to this host is TLS-encrypted.' })
  } else if (url.protocol === 'http:') {
    checks.push({ id: 'https', label: 'Insecure HTTP (no TLS)', status: 'fail', detail: 'Plain HTTP: anyone on the path can swap the download for malware.' })
    findings.push({ id: 'http', title: 'Insecure HTTP download', detail: 'The file would travel unencrypted. A network attacker (public Wi-Fi, compromised router) can replace it in transit. Never download executables over HTTP.', severity: 'high', category: 'Transport' })
  } else {
    checks.push({ id: 'https', label: `Unusual protocol: ${url.protocol}`, status: 'warn', detail: 'Non-HTTP(S) scheme.' })
    findings.push({ id: 'proto', title: `Unusual protocol (${url.protocol})`, detail: 'Download links should be https:. Other schemes are a distribution red flag.', severity: 'medium', category: 'Transport' })
  }

  // ---- Userinfo trick ----
  if (url.username || url.password) {
    checks.push({ id: 'userinfo', label: 'Embedded credentials in URL (@ trick)', status: 'fail', detail: `URL has userinfo “${url.username}@…” — the real host is after the @. Classic phishing disguise.` })
    findings.push({ id: 'userinfo', title: 'URL userinfo (@) disguise', detail: 'Everything before the final “@” is treated as a username, not the destination. Attackers hide the real host there.', severity: 'high', category: 'URL structure', evidence: url.toString() })
  }

  // ---- IP literal ----
  if (domain.isIP) {
    checks.push({ id: 'ip', label: 'Raw IP address host', status: 'fail', detail: `${hostname} is an IP literal — no domain reputation, no TLS identity worth trusting.` })
    findings.push({ id: 'ip-host', title: 'Raw IP-literal host', detail: 'Legitimate software is served from domains with reputations and certificates. IP-hosted “installers” are a strong malware-distribution signal.', severity: 'high', category: 'Domain', evidence: hostname })
  } else {
    checks.push({ id: 'ip', label: 'Named domain host', status: 'pass', detail: `Registrable domain: ${domain.registrableDomain}` })
  }

  // ---- Punycode / homograph ----
  if (domain.isPunycode) {
    let decoded = ''
    try {
      decoded = new URL(`http://${hostname}/`).hostname
    } catch { /* ignore */ }
    checks.push({ id: 'punycode', label: 'Punycode (xn--) label — possible homograph', status: 'fail', detail: `Labels: ${domain.punycodeLabels.join(', ')}${decoded && decoded !== hostname ? ` → renders as “${decoded}”` : ''}. Punycode can draw look-alike Unicode brands.` })
    findings.push({ id: 'punycode', title: 'Punycode / homograph domain', detail: 'An “xn--” label encodes non-ASCII characters that render like Latin brand letters (e.g. Cyrillic а). This is the backbone of homograph phishing.', severity: 'critical', category: 'Domain', evidence: hostname })
  } else {
    checks.push({ id: 'punycode', label: 'No punycode / homograph encoding', status: 'pass', detail: 'Hostname is plain ASCII without xn-- labels.' })
  }
  if (/[^\x00-\x7F]/.test(hostname) && !domain.isPunycode) {
    findings.push({ id: 'unicode-host', title: 'Non-ASCII characters in hostname', detail: 'Look-alike Unicode glyphs may be impersonating a brand.', severity: 'critical', category: 'Domain' })
  }

  // ---- Trusted exact ----
  if (domain.isTrustedExact) {
    checks.push({ id: 'trusted', label: `Verified publisher domain (${domain.registrableDomain})`, status: 'pass', detail: 'Exact match against a known software publisher domain.' })
    findings.push({ id: 'trusted-domain', title: `Trusted publisher domain: ${domain.registrableDomain}`, detail: 'This is the real domain of a well-known software publisher (exact registrable-domain match, not a subdomain trick).', severity: 'pass', category: 'Domain reputation' })
  }

  // ---- Typosquat ----
  if (domain.typosquat) {
    const t = domain.typosquat
    checks.push({ id: 'typosquat', label: `Typosquat of ${t.targetDomain}`, status: 'fail', detail: t.viaConfusable ? `“${domain.sld}” normalizes to “${t.target}” after confusable mapping (0→o, 1→l, rn→m…).` : `Edit distance ${t.distance} from “${t.target}” (target: ${t.targetDomain}).` })
    findings.push({
      id: 'typosquat',
      title: `Typosquatted domain impersonating ${t.targetDomain}`,
      detail: `“${domain.registrableDomain}” is ${t.distance} edit${t.distance === 1 ? '' : 's'} away from the real ${t.targetDomain}${t.viaConfusable ? ' once look-alike characters (0/o, 1/l, rn/m) are normalised' : ''}. This is the fake-installer pattern: close enough to trust at a glance.`,
      severity: 'critical',
      category: 'Domain',
      evidence: `${hostname}  ≈  ${t.targetDomain}`,
    })
  } else if (!domain.isIP && !domain.isTrustedExact) {
    checks.push({ id: 'typosquat', label: 'No typosquat match vs major brands', status: 'pass', detail: 'SLD is not within edit distance 1–2 of known publisher brands.' })
  }

  // ---- Subdomain impersonation ----
  if (domain.isSubdomainImpersonation) {
    checks.push({ id: 'subdomain-trick', label: `Brand name buried in subdomain (${domain.impersonatedBrand ?? 'trusted brand'})`, status: 'fail', detail: `Real registrable domain is ${domain.registrableDomain}; the trusted-looking name is just a subdomain label.` })
    findings.push({ id: 'subdomain-trick', title: 'Subdomain impersonation', detail: `The host reads like “${domain.impersonatedBrand}” but you are actually going to ${domain.registrableDomain}. Always check the registrable domain (last two labels).`, severity: 'critical', category: 'Domain', evidence: hostname })
  }

  // ---- Shared-hosting platform (vercel.app, github.io, netlify.app…) ----
  if (domain.isSharedHosting) {
    checks.push({ id: 'shared-hosting', label: `Shared hosting domain (${domain.registrableDomain})`, status: 'warn', detail: `Anyone can publish under ${domain.registrableDomain} — the exact subdomain (“${domain.subdomain || hostname}”) is the publisher. Judge that name, not the platform.` })
    findings.push({
      id: 'shared-hosting',
      title: downloadExtension ? 'Direct download hosted on a shared platform' : 'Shared-hosting domain — publisher is the subdomain',
      detail: downloadExtension
        ? `“${fileName ?? downloadExtension}” is served from ${hostname}, a free shared-hosting subdomain anyone can deploy. There is no publisher reputation attached to ${domain.registrableDomain} itself — verify the exact subdomain and the file's fingerprint against the maker's official site.`
        : `${hostname} sits on ${domain.registrableDomain}, a shared-hosting platform where anyone can publish for free. The platform being legitimate does not vouch for this specific subdomain — check the exact name above.`,
      severity: downloadExtension ? 'high' : 'low',
      category: 'Domain',
      evidence: hostname,
    })
  }

  // ---- TLD swap: exact brand name, wrong ending (google.cm) ----
  if (domain.tldSwap) {
    checks.push({ id: 'tld-swap', label: `Brand name with wrong ending (looks like ${domain.tldSwap.targetDomain})`, status: 'fail', detail: `Uses the exact name “${domain.sld}” but ends in .${domain.tld} instead of the real brand's ending. Classic look-alike registration.` })
    findings.push({
      id: 'tld-swap',
      title: `Look-alike domain: ${domain.registrableDomain} borrows the ${domain.sld} name`,
      detail: `The real ${domain.sld} is ${domain.tldSwap.targetDomain}. This domain copies the exact brand name under a different ending (.${domain.tld}) — a long-lived phishing trick (e.g. google.cm).${downloadExtension ? ' It also points straight at a downloadable file, which raises the stakes.' : ''}`,
      severity: downloadExtension ? 'high' : 'medium',
      category: 'Domain',
      evidence: `${domain.registrableDomain}  ≠  ${domain.tldSwap.targetDomain}`,
    })
  }

  // ---- Brand embedding: secure-paypal style domains ----
  if (domain.brandEmbedding) {
    checks.push({ id: 'brand-embedding', label: `Brand name embedded with lure words (${domain.brandEmbedding.brand})`, status: 'fail', detail: `The domain stuffs the ${domain.brandEmbedding.brand} name together with trust words like “secure/login” — a classic impersonation pattern. Real brands don’t need to say it in the domain.` })
    findings.push({
      id: 'brand-embedding',
      title: `Brand name embedded in domain (${domain.brandEmbedding.targetDomain} look-alike)`,
      detail: `“${domain.registrableDomain}” embeds the ${domain.brandEmbedding.brand} name next to lure words. Attackers register these so a rushed reader sees the brand and trusts the link.`,
      severity: downloadExtension ? 'high' : 'medium',
      category: 'Domain',
      evidence: domain.registrableDomain,
    })
  }

  // ---- Depth / weirdness ----
  if (domain.depth >= 5) {
    checks.push({ id: 'depth', label: 'Unusually deep subdomain chain', status: 'warn', detail: `${domain.depth} labels — deep chains are used to disguise the real domain.` })
    findings.push({ id: 'deep-host', title: 'Very deep subdomain chain', detail: `${domain.depth} labels push the real domain far right, out of casual sight.`, severity: 'low', category: 'URL structure' })
  }
  if (URL_SHORTENERS.has(domain.registrableDomain)) {
    checks.push({ id: 'shortener', label: 'URL shortener — destination hidden', status: 'warn', detail: `${domain.registrableDomain} redirects are opaque; the final host cannot be vetted from this link alone.` })
    findings.push({ id: 'shortener', title: 'URL shortener hides destination', detail: 'You cannot see (or reputation-check) the real host behind a shortener. Expand it before trusting it.', severity: 'medium', category: 'URL structure' })
  }
  if (url.port && !['443', '80', ''].includes(url.port)) {
    checks.push({ id: 'port', label: `Non-standard port ${url.port}`, status: 'warn', detail: 'Downloads on odd ports often bypass simple proxy/AV rules.' })
    findings.push({ id: 'port', title: `Non-standard port (${url.port})`, detail: 'Software downloads should use 443. Odd ports are a bypass technique.', severity: 'low', category: 'URL structure' })
  }

  // ---- Downloadable payload in path ----
  if (downloadExtension) {
    checks.push({ id: 'payload-ext', label: `Direct download: .${downloadExtension.replace('.', '')} file`, status: domain.isTrustedExact ? 'info' : 'warn', detail: fileName ? `Path ends in “${fileName}”.` : 'Direct file link.' })
    if (!domain.isTrustedExact) {
      findings.push({ id: 'payload-ext', title: `Direct ${downloadExtension} download from unvetted host`, detail: 'The link points straight at an executable/archive. Combined with an unrecognised domain, this is exactly how fake installers are delivered.', severity: 'medium', category: 'Payload', evidence: fileName ?? url.pathname })
    } else {
      findings.push({ id: 'payload-ext', title: `Direct ${downloadExtension} download from trusted domain`, detail: `“${fileName}” is served by ${domain.registrableDomain}. Verify the checksum after downloading.`, severity: 'info', category: 'Payload' })
    }
  }

  if (!domain.isTrustedExact && !domain.typosquat && !domain.tldSwap && !domain.brandEmbedding && !domain.isSharedHosting && !domain.isIP && !domain.isPunycode) {
    checks.push({ id: 'unknown-domain', label: 'Domain not in trusted publisher list', status: 'warn', detail: `${domain.registrableDomain} is not a recognised major publisher. That alone isn\u2019t guilt — indie tools live here — but it earns no automatic trust.` })
    findings.push({ id: 'unknown-domain', title: 'Unrecognised publisher domain', detail: `${domain.registrableDomain} has no entry in GateKeep\u2019s trusted-publisher list. Download only if you can verify the publisher independently.`, severity: 'low', category: 'Domain reputation' })
  }

  // ---- GitHub release trust ----
  const gh = parseGithubRelease(url)
  let github: GithubMeta | null = null
  let githubFetchError: string | null = null
  if (gh) {
    try {
      github = await fetchGithubMeta(gh.owner, gh.repo, gh.tag)
    } catch (e) {
      githubFetchError = e instanceof Error ? e.message : 'GitHub lookup failed.'
    }
    if (github) {
      const yrs = github.ageDays / 365.25
      if (github.ageDays >= 365 && github.stars >= 1000) {
        findings.push({ id: 'gh-established', title: `Established GitHub repo (${github.fullName})`, detail: `Created ${github.createdAt.slice(0, 10)} · ${github.stars.toLocaleString()} stars · ${github.forks.toLocaleString()} forks. Long-lived, widely-watched projects are much harder to fake after the fact.`, severity: 'pass', category: 'GitHub publisher trust' })
      } else if (github.ageDays >= 90 && github.stars >= 100) {
        findings.push({ id: 'gh-mid', title: `Moderately established GitHub repo (${github.fullName})`, detail: `${github.ageDays} days old · ${github.stars.toLocaleString()} stars. Reasonable signals, but verify release checksums.`, severity: 'low', category: 'GitHub publisher trust' })
      } else if (github.ageDays < 30 || github.stars < 10) {
        findings.push({ id: 'gh-young', title: 'Young / low-traction GitHub repo', detail: `${github.fullName} is ${github.ageDays} days old with ${github.stars} stars. Fresh repos publishing “installers” are a common malware pattern — popularity takes time to earn.`, severity: 'high', category: 'GitHub publisher trust' })
      } else {
        findings.push({ id: 'gh-newish', title: 'Newer GitHub repo — limited reputation history', detail: `${github.fullName} · ${github.ageDays} days old · ${github.stars.toLocaleString()} stars. Check the release assets and author history manually.`, severity: 'medium', category: 'GitHub publisher trust' })
      }
      if (github.archived) {
        findings.push({ id: 'gh-archived', title: 'Repo is archived / unmaintained', detail: 'The project is read-only — late “updates” attached elsewhere are suspect.', severity: 'medium', category: 'GitHub publisher trust' })
      }
      if (!github.license && github.ageDays > 365) {
        findings.push({ id: 'gh-nolicense', title: 'No license file on repo', detail: 'Established projects usually declare a license. Not fatal, but noted.', severity: 'low', category: 'GitHub publisher trust' })
      }
      if (github.release) {
        const rel = github.release
        findings.push({ id: 'gh-release', title: `Release ${rel.tag} · ${rel.assets.length} asset(s)`, detail: `${rel.name}${rel.prerelease ? ' (pre-release)' : ''}${rel.isDraft ? ' (draft)' : ''} — published ${rel.publishedAt ? rel.publishedAt.slice(0, 10) : 'unknown date'}. ${rel.assets.length > 0 ? rel.assets.map((a) => a.name).slice(0, 4).join(', ') + (rel.assets.length > 4 ? '…' : '') : 'No downloadable assets are listed through the GitHub API for this release (some projects host files via their release page or website instead) — always download from the linked release page.'}`, severity: 'info', category: 'GitHub release' })
        const withDigest = rel.assets.filter((a) => a.digest).length
        if (rel.assets.length > 0 && withDigest === rel.assets.length) {
          findings.push({ id: 'gh-digest', title: 'Release assets carry SHA-256 digests', detail: 'GitHub publishes digests for these assets — compare them after downloading (GateKeep shows the hash for dropped files).', severity: 'pass', category: 'GitHub release' })
        }
        if (rel.prerelease) {
          findings.push({ id: 'gh-prerelease', title: 'Pre-release build', detail: 'Pre-releases skip some vetting. Prefer a stable release.', severity: 'low', category: 'GitHub release' })
        }
      }
    } else {
      findings.push({ id: 'gh-fetch-failed', title: 'Could not verify repo live from GitHub API', detail: `${githubFetchError ?? 'Lookup failed.'} The github.com domain itself is trusted; repo reputation could not be confirmed right now (rate limit / offline).`, severity: 'low', category: 'GitHub publisher trust' })
      if (downloadExtension) {
        // Precision guard: github.com being genuine says nothing about an
        // arbitrary repo's release. Without live repo data (age/stars), a
        // direct executable link must never score "Safe" — anyone can
        // upload a binary to a brand-new repo.
        findings.push({
          id: 'gh-unverified-payload',
          title: 'Direct download from a GitHub repo we could not verify',
          detail: `This link points straight at ${fileName ?? downloadExtension}, but the publisher\u2019s track record (repo age, stars, release history) could not be checked just now. Treat it like any other untrusted download: verify the repo on github.com yourself and compare the file's SHA-256 after downloading.`,
          severity: 'high',
          category: 'GitHub publisher trust',
          evidence: `${gh.owner}/${gh.repo}`,
        })
      }
    }
  }

  // ---- Redirect / resolution map (parsed stages; we never fetch the payload URL) ----
  const steps: RedirectStep[] = []
  steps.push({ step: 1, label: 'You paste this link', detail: url.toString().slice(0, 160), status: downloadExtension || domain.typosquat || domain.isIP ? 'warn' : 'info' })
  steps.push({ step: 2, label: `Host resolves to ${domain.registrableDomain}`, detail: domain.isIP ? `${hostname} is a raw IP — no domain to reputation-check.` : `Subdomain “${domain.subdomain || '—'}” · Domain ${domain.registrableDomain} · TLD .${domain.tld}`, status: domain.isIP || domain.typosquat || domain.isPunycode || domain.isSubdomainImpersonation ? 'fail' : domain.isTrustedExact ? 'pass' : 'warn' })
  if (URL_SHORTENERS.has(domain.registrableDomain)) {
    steps.push({ step: 3, label: 'Shortener redirect (destination hidden)', detail: 'GateKeep stops here by design — it never follows unknown redirect chains into an executable download.', status: 'warn' })
  }
  if (gh) {
    steps.push({ step: steps.length + 1, label: `github.com/${gh.owner}/${gh.repo} — GitHub API lookup`, detail: github ? `Repo ${github.ageDays}d old · ${github.stars.toLocaleString()}★ · ${github.forks.toLocaleString()} forks${github.release ? ` · release ${github.release.tag} (${github.release.assets.length} assets)` : ''}` : `Live lookup failed: ${githubFetchError ?? 'unknown error'}`, status: github ? (github.ageDays >= 365 && github.stars >= 1000 ? 'pass' : 'warn') : 'warn' })
  }
  steps.push({
    step: steps.length + 1,
    label: downloadExtension ? `Payload: ${fileName ?? downloadExtension}` : 'Final destination (page / installer flow)',
    detail: downloadExtension
      ? domain.isTrustedExact
        ? 'Direct file from a trusted publisher domain — verify checksum after download, then inspect the dropped file in GateKeep.'
        : 'Direct executable/archive from an unvetted host. The safe move is to download into quarantine (or not at all) and drop the file into GateKeep / VirusTotal by hash.'
      : 'No direct executable in the path. Landing pages can still trigger downloads — inspect any file it offers you.',
    status: domain.isTrustedExact && downloadExtension ? 'pass' : downloadExtension && !domain.isTrustedExact ? 'warn' : 'info',
  })
  steps.push({ step: steps.length + 1, label: 'GateKeep policy', detail: 'GateKeep parses and, for GitHub, queries the public API. It NEVER downloads the target file — your bandwidth and machine stay clean.', status: 'pass' })

  // ---- On-device ML threat model (GateKeep-URL-Net) ------------------------
  // A logistic model trained offline on 340k real URLs, exported to
  // src/lib/ml/url_model.json and evaluated here in <1 ms. It reads only the
  // URL string — no network. Findings bands: ≥0.85 high · ≥0.60 medium ·
  // ≤0.15 pass (otherwise the middle pane still shows the full assessment).
  const ml = assessUrl(rawInput)
  const mlPct = Math.round(ml.maliciousProbability * 100)
  const mlTop = ml.contributions
    .slice(0, 3)
    .map((c) => `${c.label} (${c.contribution >= 0 ? '+' : ''}${c.contribution.toFixed(2)})`)
    .join(', ')
  const mlEvidence = `p=${ml.maliciousProbability.toFixed(3)} · ${ml.band} · ${ml.model.name} v${ml.model.version}`
  if (ml.maliciousProbability >= 0.85) {
    findings.push({
      id: 'ml-malicious',
      title: `ML model flags this link as malicious (${mlPct}%)`,
      detail: `${ml.model.name} — a logistic model trained offline on ${ml.model.datasetRows.toLocaleString()} real phishing/benign URLs — scores this link ${ml.maliciousProbability.toFixed(3)} malicious from its lexical structure alone. Strongest signals: ${mlTop}. The model runs inside this tab; the assessment was computed locally.`,
      severity: 'high',
      category: 'ML model',
      evidence: mlEvidence,
    })
  } else if (ml.maliciousProbability >= 0.6) {
    findings.push({
      id: 'ml-suspicious',
      title: `ML model sees elevated risk (${mlPct}%)`,
      detail: `${ml.model.name} scores this link ${ml.maliciousProbability.toFixed(3)} malicious — below the flag threshold, but not clean either. Strongest signals: ${mlTop}. Treat as a probability, not a verdict; the rule-based findings above carry the specific evidence.`,
      severity: 'medium',
      category: 'ML model',
      evidence: mlEvidence,
    })
  } else if (ml.maliciousProbability <= 0.15) {
    findings.push({
      id: 'ml-benign',
      title: `ML model reads benign patterns (${mlPct}% malicious)`,
      detail: `${ml.model.name} scores this link ${ml.maliciousProbability.toFixed(3)} malicious — its lexical shape matches the benign side of the training corpus. This is one signal among the checks above, not a guarantee.`,
      severity: 'pass',
      category: 'ML model',
      evidence: mlEvidence,
    })
  }

  const score = computeScore(findings)
  const verdict = verdictForScore(score)
  const top = findings.find((f) => f.severity === 'critical') ?? findings.find((f) => f.severity === 'high') ?? findings.find((f) => f.severity === 'medium')
  const ctx = gh && github
    ? `Publisher check: ${github.fullName}, ${github.ageDays >= 365 ? 'over a year old' : `${github.ageDays} days old`}, ${github.stars.toLocaleString()} stars.`
    : gh
      ? 'The github.com domain is genuine, but live repo reputation could not be fetched this time.'
      : undefined

  return {
    kind: 'url',
    id: uid(),
    rawUrl: rawInput.trim(),
    normalizedUrl: url.toString(),
    protocol: url.protocol,
    hostname,
    registrableDomain: domain.registrableDomain,
    subdomain: domain.subdomain,
    path: url.pathname,
    fileName,
    downloadExtension,
    domain,
    domainChecks: checks,
    redirectMap: steps,
    isGithubRelease: Boolean(gh),
    githubOwner: gh?.owner,
    githubRepo: gh?.repo,
    githubTag: gh?.tag ?? null,
    github,
    githubFetchError,
    findings,
    ml,
    source,
    scannedAt: new Date().toISOString(),
    score,
    verdict,
    recommendation: recommendationFor(verdict, top, ctx),
    sandboxSteps: sandboxStepsFor(verdict, true),
  }
}
