import type { FileReport, Finding, ScriptFinding } from './types'
import { sha256Hex, formatBytes } from './hash'
import { detectMagicBytes, shannonEntropy, extensionOf, isDoubleExtension, extensionMatchesMagic } from './magic'
import { inspectArchive, isZipFileName } from './archive'
import { scanScriptText, decodeText, looksLikeText } from './scriptScan'
import { computeScore, verdictForScore, recommendationFor, sandboxStepsFor } from './scoring'

let counter = 0
function uid() {
  counter++
  return `file-${Date.now()}-${counter}`
}

export async function inspectFileBuffer(name: string, buffer: ArrayBuffer, source: 'local' | 'preset' = 'local'): Promise<FileReport> {
  const bytes = new Uint8Array(buffer)
  const sha256 = await sha256Hex(bytes)
  let magic = detectMagicBytes(bytes)
  const entropy = shannonEntropy(bytes)
  const ext = extensionOf(name)
  const dbl = isDoubleExtension(name)
  const findings: Finding[] = []

  const looksText = looksLikeText(bytes) && magic.format !== 'pe' && magic.family !== 'pe'
  const isScriptLike = ['script', 'text'].includes(magic.family) || ['.ps1', '.bat', '.cmd', '.vbs', '.js', '.sh', '.py', '.jse', '.wsf', '.hta'].includes(ext)

  let scriptFindings: ScriptFinding[] = []
  let textPreview: string | undefined

  // --- Archive inspection (real JSZip unpack, in memory) ---
  let archive: FileReport['archive']
  const zipLike = magic.family === 'zip' || isZipFileName(name)
  if (zipLike && bytes.length > 0) {
    try {
      archive = await inspectArchive(buffer, name)
      if (archive.isApk && magic.format === 'zip') {
        magic = { ...magic, format: 'apk', label: 'Android APK (ZIP container)', detail: 'ZIP container carrying AndroidManifest.xml — Android APK. Sideloaded APKs bypass store review.' }
      }
      if (archive.nestedPayloads.length > 0) {
        const disguised = archive.nestedPayloads.filter((e) => e.isDoubleExtension)
        findings.push({
          id: 'nested-payloads',
          title: `${archive.nestedPayloads.length} executable/script payload${archive.nestedPayloads.length > 1 ? 's' : ''} nested in archive`,
          detail: disguised.length
            ? `Archive hides runnable files behind innocent-looking names (${disguised.map((e) => e.path).join(', ')}). Double extensions are a classic mail-drop trick: Windows hides the real extension by default.`
            : `Archive contains runnable content: ${archive.nestedPayloads.map((e) => e.path).join(', ')}. Treat the archive as an installer, not a document.`,
          // Any runnable payload inside an archive is a high-severity signal:
          // a zip that merely "contains an installer" is how most fake-setup
          // bundles arrive, disguised or not.
          severity: 'high',
          category: 'Archive',
          evidence: archive.nestedPayloads.map((e) => e.path).join('  ·  '),
        })
      }
      if (archive.scriptFindings.length > 0) {
        scriptFindings = archive.scriptFindings
        const crit = archive.scriptFindings.filter((s) => s.severity === 'critical')
        findings.push({
          id: 'embedded-script',
          title: `${archive.scriptFindings.length} suspicious script pattern${archive.scriptFindings.length > 1 ? 's' : ''} inside archive`,
          detail: crit.length
            ? `Embedded scripts contain ${crit.length} critical pattern(s) (e.g. ${crit[0].label}). This is dropper behaviour, not a normal document archive.`
            : `Embedded scripts look like loaders: ${archive.scriptFindings.slice(0, 3).map((s) => s.label).join('; ')}.`,
          severity: crit.length ? 'critical' : 'high',
          category: 'Embedded scripts',
          evidence: archive.scriptFindings[0] ? `${archive.scriptFindings[0].source}:${archive.scriptFindings[0].line} — ${archive.scriptFindings[0].excerpt}` : undefined,
        })
      }
      if (archive.entries.some((e) => e.hasTraversal)) {
        findings.push({ id: 'traversal', title: 'Path-traversal entries in archive', detail: 'An entry escapes the extraction folder (../) — extraction could overwrite files outside the target directory ("zip slip").', severity: 'high', category: 'Archive' })
      }
      if (archive.compressionRatio !== null && archive.compressionRatio > 100 && archive.totalUncompressedSize > 10 * 1024 * 1024) {
        findings.push({ id: 'zipbomb', title: 'Possible zip-bomb (extreme compression ratio)', detail: `Expands from ${formatBytes(archive.compressedSize)} to ${formatBytes(archive.totalUncompressedSize)} (~${archive.compressionRatio.toFixed(0)}×). Extract only in a sandbox with disk limits.`, severity: 'medium', category: 'Archive' })
      }
      if (archive.apkPermissions && archive.apkPermissions.dangerous.length > 0) {
        const dp = archive.apkPermissions.dangerous
        findings.push({
          id: 'apk-permissions',
          title: `APK asks for ${dp.length} dangerous permission${dp.length === 1 ? '' : 's'}`,
          detail: `This app wants access to: ${dp.join(', ')}. ${dp.length >= 3 ? 'That is a lot of sensitive access for a sideloaded app — read each one on Android\u2019s install screen and ask why it needs it.' : 'Check the install screen carefully and ask why it needs this access.'}${archive.apkPermissions.other.length ? ` It also lists ${archive.apkPermissions.other.length} ordinary permission(s): ${archive.apkPermissions.other.join(', ')}.` : ''}`,
          severity: dp.length >= 3 ? 'high' : 'medium',
          category: 'Android permissions',
          evidence: dp.map((p) => `android.permission.${p}`).join('  ·  '),
        })
      }
      if (archive.nestedPayloads.length === 0 && archive.scriptFindings.length === 0 && archive.entries.length > 0) {
        findings.push({ id: 'archive-clean', title: 'Archive contents inspected — no nested payloads', detail: `Unpacked ${archive.fileCount} file(s) in memory. No embedded executables or scripts were hiding inside.`, severity: 'pass', category: 'Archive' })
      }
    } catch {
      findings.push({ id: 'archive-corrupt', title: 'Archive could not be unpacked', detail: 'Magic bytes claim ZIP/APK but JSZip could not list the central directory. The file may be corrupt, encrypted, capped, or deliberately malformed.', severity: 'medium', category: 'Archive' })
    }
  }

  // --- Direct script inspection ---
  if (!zipLike && isScriptLike && looksText) {
    const text = decodeText(bytes)
    textPreview = text.slice(0, 6000)
    scriptFindings = scanScriptText(text, name)
    if (scriptFindings.length > 0) {
      const crit = scriptFindings.filter((s) => s.severity === 'critical')
      const high = scriptFindings.filter((s) => s.severity === 'high')
      const loaderCombo = high.length >= 2
      findings.push({
        id: 'script-patterns',
        title: `${scriptFindings.length} suspicious command pattern${scriptFindings.length > 1 ? 's' : ''} in script`,
        detail: loaderCombo
          ? `Download-and-execute loader combination: ${high.map((s) => s.label).join(' + ')}. Fetching code and immediately running it is the textbook dropper pattern.`
          : crit.length || high.length
            ? `Top hit: ${crit[0]?.label ?? high[0].label}. ${crit[0]?.detail ?? high[0].detail}`
            : `Notable patterns: ${scriptFindings.slice(0, 3).map((s) => s.label).join('; ')}.`,
        severity: crit.length || loaderCombo ? 'critical' : high.length ? 'high' : 'medium',
        category: 'Script analysis',
        evidence: scriptFindings[0] ? `Line ${scriptFindings[0].line}: ${scriptFindings[0].excerpt}` : undefined,
      })
    } else {
      findings.push({ id: 'script-clean', title: 'Script read line-by-line — no known-dangerous commands', detail: 'No Invoke-Expression, download cradles, webhook exfiltration, encoded shells, or persistence writes were found. (Heuristics can miss novel obfuscation.)', severity: 'pass', category: 'Script analysis' })
    }
  } else if (!zipLike && looksText && magic.format === 'text') {
    textPreview = decodeText(bytes).slice(0, 6000)
  }

  // --- Extension spoofing (magic bytes vs declared extension) ---
  const matches = extensionMatchesMagic(ext, magic.family, magic.format)
  if (ext && !matches && magic.format !== 'unknown' && magic.format !== 'text') {
    findings.push({
      id: 'ext-spoof',
      title: 'Extension spoofing: content ≠ file name',
      detail: `Named ".${ext.replace('.', '')}" but magic bytes say ${magic.label}. Something is deliberately mislabelled — a renamed executable is the most common explanation.`,
      severity: 'critical',
      category: 'Magic bytes',
      evidence: `Signature ${magic.signatureHex} → ${magic.label}`,
    })
  } else if (magic.format !== 'unknown') {
    findings.push({ id: 'magic-match', title: `Magic bytes confirm: ${magic.label}`, detail: `${magic.detail} Signature ${magic.signatureHex}.${ext ? ` Extension ".${ext.replace('.', '')}" agrees.` : ''}`, severity: 'pass', category: 'Magic bytes' })
  } else {
    findings.push({ id: 'magic-unknown', title: 'Unrecognised file signature', detail: 'The first bytes match no known format. Could be raw data, a custom format — or a header deliberately stripped.', severity: 'medium', category: 'Magic bytes', evidence: `Head (hex): ${magic.signatureHex}` })
  }

  // --- Double extension on the outer file ---
  if (dbl) {
    findings.push({ id: 'double-ext', title: 'Disguised double extension', detail: `“${name}” uses a document/image extension in the middle and a runnable one at the end. With “hide extensions” on (Windows default), you only see the innocent part.`, severity: 'high', category: 'File name' })
  }

  // --- Direct executable ---
  if (magic.format === 'pe' || magic.format === 'elf' || magic.format === 'macho' || magic.format === 'macho-fat') {
    findings.push({ id: 'direct-exec', title: 'Directly executable binary', detail: `${magic.label} runs natively. ${ext === '.pkg' || ext === '.dmg' ? '' : 'Only run it if you fully trust where it came from — binaries can do anything your account can.'}`, severity: 'medium', category: 'File type' })
  }
  if (magic.format === 'apk' || (isZipFileName(name) && archive?.isApk)) {
    findings.push({ id: 'apk-sideload', title: 'Sideloadable Android APK', detail: 'APKs install outside Google Play review. Verify the signing certificate / hash against the developer\u2019s official release page before installing.', severity: 'medium', category: 'File type' })
  }
  if (magic.format === 'ole' && (ext === '.msi')) {
    findings.push({ id: 'msi-note', title: 'MSI installer package (OLE compound file)', detail: 'MSI packages run with elevated privileges. Check the publisher signature before accepting the UAC prompt.', severity: 'medium', category: 'File type' })
  }

  // --- Provenance: bytes alone can never prove who published a binary ---
  // GateKeep can verify the real format and fingerprint of a binary, but it
  // cannot verify a code signature/publisher identity from the bytes in a
  // browser. An unknown installable binary therefore can never score "Safe"
  // on format checks alone — at best it is Caution until the SHA-256 matches
  // the publisher's official published hash/signature.
  const isInstallableBinary =
    ['pe', 'elf', 'macho', 'macho-fat', 'dmg', 'apk'].includes(magic.format) ||
    (magic.format === 'ole' && ext === '.msi')
  if (isInstallableBinary) {
    findings.push({
      id: 'unknown-publisher',
      title: 'Unknown publisher — identity can\u2019t be verified from the file alone',
      detail: 'GateKeep verified what this file is and its fingerprint, but not who made it. Only run installable binaries whose SHA-256 (left pane) matches a hash or signature published on the maker\u2019s official website — a renamed or repacked binary will not match.',
      severity: 'high',
      category: 'Provenance',
    })
  }

  // --- Entropy / obfuscation ---
  const entropyFlag: FileReport['entropyFlag'] = entropy > 7.5 ? 'high' : entropy > 7.0 ? 'elevated' : 'normal'
  if (entropyFlag === 'high' && magic.format !== 'gzip' && magic.format !== '7z') {
    findings.push({ id: 'entropy-high', title: `High entropy (${entropy.toFixed(2)} bits/byte)`, detail: 'Near-random byte distribution suggests packing or encryption. Packed binaries are a favourite hiding place for payloads — and also used by legitimate protectors, so treat as a strong “look closer”.', severity: 'medium', category: 'Obfuscation', evidence: `Shannon entropy ${entropy}/8` })
  } else if (entropyFlag === 'elevated') {
    findings.push({ id: 'entropy-elevated', title: `Elevated entropy (${entropy.toFixed(2)} bits/byte)`, detail: 'Byte distribution leans packed/compressed. Normal for installers and archives; unusual for documents.', severity: 'low', category: 'Obfuscation' })
  }

  // --- Size sanity ---
  if (bytes.length === 0) {
    findings.push({ id: 'empty', title: 'Empty file (0 bytes)', detail: 'Nothing to execute — but also nothing legitimate to download. Treat as a dead drop or decoy.', severity: 'low', category: 'File' })
  }

  const score = computeScore(findings)
  const verdict = verdictForScore(score)
  const top = findings.find((f) => f.severity === 'critical') ?? findings.find((f) => f.severity === 'high') ?? findings.find((f) => f.severity === 'medium')
  const ctx = archive?.isApk ? 'This is an Android APK: Android itself will still ask you to allow “install unknown apps”.' : undefined

  return {
    kind: 'file',
    id: uid(),
    name,
    size: bytes.length,
    sha256,
    magic,
    entropy,
    entropyFlag,
    isDoubleExtension: dbl,
    extension: ext,
    findings,
    archive,
    scriptFindings,
    textPreview,
    source,
    scannedAt: new Date().toISOString(),
    score,
    verdict,
    recommendation: recommendationFor(verdict, top, ctx),
    sandboxSteps: sandboxStepsFor(verdict, false),
  }
}
