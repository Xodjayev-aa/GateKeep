import type { UrlMlAssessment } from './ml/model'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'pass'
export type Verdict = 'Safe' | 'Caution' | 'Dangerous'

export interface Finding {
  id: string
  title: string
  detail: string
  severity: Severity
  category: string
  evidence?: string
}

export interface ScriptFinding {
  patternId: string
  label: string
  severity: Severity
  line: number
  excerpt: string
  detail: string
  source: string
}

export type MagicFormat =
  | 'pe' | 'zip' | 'apk' | 'elf' | 'macho' | 'macho-fat' | 'pdf' | 'png' | 'jpeg' | 'gif'
  | 'rar' | '7z' | 'gzip' | 'dmg' | 'ole' | 'script' | 'text' | 'unknown'

export interface MagicResult {
  format: MagicFormat
  label: string
  /** detected family used for extension-spoof comparison, e.g. "pe", "zip", "pdf" */
  family: string
  signatureHex: string
  detail: string
}

export interface ArchiveEntry {
  path: string
  depth: number
  isDirectory: boolean
  size: number | null
  extension: string
  isExecutable: boolean
  isScript: boolean
  isDoubleExtension: boolean
  hasTraversal: boolean
  magicLabel?: string
}

export interface ApkPermissions {
  /** Normalised names without the android.permission. prefix, e.g. SEND_SMS */
  dangerous: string[]
  /** Other android.permission.* strings found in the manifest */
  other: string[]
}

export interface ArchiveReport {
  format: string
  entryCount: number
  fileCount: number
  totalUncompressedSize: number
  compressedSize: number
  compressionRatio: number | null
  entries: ArchiveEntry[]
  nestedPayloads: ArchiveEntry[]
  scriptFindings: ScriptFinding[]
  isApk: boolean
  apkPermissions?: ApkPermissions
  flags: string[]
}

export interface FileReport {
  kind: 'file'
  id: string
  name: string
  size: number
  sha256: string
  magic: MagicResult
  entropy: number
  entropyFlag: 'normal' | 'elevated' | 'high'
  isDoubleExtension: boolean
  extension: string
  findings: Finding[]
  archive?: ArchiveReport
  scriptFindings: ScriptFinding[]
  textPreview?: string
  source: 'local' | 'preset'
  scannedAt: string
  score: number
  verdict: Verdict
  recommendation: string
  sandboxSteps: string[]
}

export interface DomainCheck {
  id: string
  label: string
  status: 'pass' | 'warn' | 'fail' | 'info'
  detail: string
}

export interface DomainInfo {
  hostname: string
  registrableDomain: string
  subdomain: string
  sld: string
  tld: string
  labels: string[]
  isIP: boolean
  isPunycode: boolean
  punycodeLabels: string[]
  isTrustedExact: boolean
  trustedMatch?: string
  typosquat?: { target: string; targetDomain: string; distance: number; viaConfusable: boolean }
  isSubdomainImpersonation: boolean
  impersonatedBrand?: string
  /** Registrable domain is a shared-hosting platform (vercel.app, github.io…) anyone can publish under. */
  isSharedHosting: boolean
  sharedHostingPlatform?: string
  /** Exact trusted-brand name used with the wrong ending, e.g. google.cm, microsoft.net. */
  tldSwap?: { targetDomain: string }
  /** Brand embedded in the SLD with lure words, e.g. secure-paypal.com. */
  brandEmbedding?: { brand: string; targetDomain: string }
  depth: number
}

export interface GithubAsset {
  name: string
  size: number
  downloadCount: number
  digest?: string | null
}

export interface GithubRelease {
  tag: string
  name: string
  publishedAt: string
  prerelease: boolean
  isDraft: boolean
  assets: GithubAsset[]
  htmlUrl: string
}

export interface GithubMeta {
  owner: string
  repo: string
  fullName: string
  description: string | null
  htmlUrl: string
  homepage: string | null
  createdAt: string
  ageDays: number
  stars: number
  forks: number
  watchers: number
  openIssues: number
  license: string | null
  archived: boolean
  defaultBranch: string
  release?: GithubRelease | null
}

export interface RedirectStep {
  step: number
  label: string
  detail: string
  status: 'pass' | 'warn' | 'fail' | 'info'
}

export interface UrlReport {
  kind: 'url'
  id: string
  rawUrl: string
  normalizedUrl: string
  protocol: string
  hostname: string
  registrableDomain: string
  subdomain: string
  path: string
  fileName: string | null
  downloadExtension: string | null
  domain: DomainInfo
  domainChecks: DomainCheck[]
  redirectMap: RedirectStep[]
  isGithubRelease: boolean
  githubOwner?: string
  githubRepo?: string
  githubTag?: string | null
  github?: GithubMeta | null
  githubFetchError?: string | null
  findings: Finding[]
  /** On-device GateKeep-URL-Net assessment (probability + explanations). */
  ml?: UrlMlAssessment
  source: 'local' | 'preset'
  scannedAt: string
  score: number
  verdict: Verdict
  recommendation: string
  sandboxSteps: string[]
}

export type ScanReport = FileReport | UrlReport
