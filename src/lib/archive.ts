import JSZip from 'jszip'
import type { ApkPermissions, ArchiveEntry, ArchiveReport, ScriptFinding } from './types'
import { extensionOf, isDoubleExtension, detectMagicBytes } from './magic'
import { scanScriptText, decodeText, looksLikeText } from './scriptScan'

export const EXECUTABLE_EXTS = new Set(['.exe', '.scr', '.msi', '.dll', '.com', '.pif', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.jar', '.apk', '.dmg', '.sh', '.elf', '.so', '.bin', '.app', '.lnk'])
export const SCRIPT_EXTS = new Set(['.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.sh', '.py', '.rb', '.pl', '.hta'])
const TEXT_EXTS = new Set(['.txt', '.md', '.json', '.xml', '.html', '.htm', '.ini', '.cfg', '.log', '.csv', '.yaml', '.yml', '.toml'])

/** Android permissions Android treats as sensitive at install/run time. */
export const DANGEROUS_APK_PERMISSIONS = new Set([
  'SEND_SMS', 'RECEIVE_SMS', 'READ_SMS', 'RECEIVE_MMS', 'RECEIVE_WAP_PUSH',
  'READ_CONTACTS', 'WRITE_CONTACTS', 'GET_ACCOUNTS',
  'READ_CALL_LOG', 'WRITE_CALL_LOG', 'READ_PHONE_STATE', 'CALL_PHONE', 'USE_SIP', 'PROCESS_OUTGOING_CALLS', 'READ_PRIVILEGED_PHONE_STATE',
  'RECORD_AUDIO', 'CAMERA',
  'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
  'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE', 'MANAGE_EXTERNAL_STORAGE',
  'READ_MEDIA_IMAGES', 'READ_MEDIA_VIDEO', 'READ_MEDIA_AUDIO', 'READ_MEDIA_VISUAL_USER_SELECTED',
  'BODY_SENSORS', 'BODY_SENSORS_BACKGROUND', 'ACTIVITY_RECOGNITION',
  'POST_NOTIFICATIONS', 'NEARBY_WIFI_DEVICES', 'BLUETOOTH_CONNECT', 'BLUETOOTH_SCAN', 'BLUETOOTH_ADVERTISE',
  'REQUEST_INSTALL_PACKAGES', 'INSTALL_PACKAGES', 'DELETE_PACKAGES',
  'SYSTEM_ALERT_WINDOW', 'WRITE_SETTINGS', 'QUERY_ALL_PACKAGES',
])

function latin1String(bytes: Uint8Array): string {
  let out = ''
  const CHUNK = 8192
  for (let i = 0; i < bytes.length; i += CHUNK) {
    out += String.fromCharCode(...bytes.subarray(i, i + CHUNK))
  }
  return out
}

/**
 * Extracts requested-android.permission.* strings from a (usually binary)
 * AndroidManifest.xml. Binary XML keeps a string pool (UTF-8 or UTF-16LE);
 * scanning both the raw latin1 view and a NUL-stripped view recovers the
 * permission names from either encoding. Best-effort by design: it lists
 * permissions that are named in the manifest, which is exactly the set
 * Android shows on the install screen.
 */
export function extractApkPermissions(manifestBytes: Uint8Array): ApkPermissions {
  const latin = latin1String(manifestBytes)
  const compact = latin.replace(/\0/g, '')
  const haystack = `${latin}\n${compact}`
  const found = new Set<string>()
  const re = /android\.permission\.([A-Z][A-Z0-9_]{2,60})/g
  let m: RegExpExecArray | null
  while ((m = re.exec(haystack)) !== null) found.add(m[1])
  const dangerous: string[] = []
  const other: string[] = []
  for (const p of [...found].sort()) {
    if (DANGEROUS_APK_PERMISSIONS.has(p)) dangerous.push(p)
    else other.push(p)
  }
  return { dangerous, other }
}

export function isNestedPayload(entry: ArchiveEntry): boolean {
  if (entry.isDirectory) return false
  return entry.isExecutable || entry.isScript
}

export async function inspectArchive(buffer: ArrayBuffer, fileName: string): Promise<ArchiveReport> {
  const zip = await JSZip.loadAsync(buffer)
  const paths = Object.keys(zip.files).sort((a, b) => a.localeCompare(b))
  const entries: ArchiveEntry[] = []
  const scriptFindings: ScriptFinding[] = []
  let totalUncompressed = 0
  let skippedLargeEntries = false
  const apkDangerous = new Set<string>()
  const apkOther = new Set<string>()
  let seenManifest = false

  for (const path of paths) {
    const file = zip.files[path]
    const isDir = file.dir || path.endsWith('/')
    const ext = extensionOf(path)
    const entry: ArchiveEntry = {
      path,
      depth: path.split('/').filter(Boolean).length,
      isDirectory: isDir,
      size: null,
      extension: ext,
      isExecutable: EXECUTABLE_EXTS.has(ext),
      isScript: SCRIPT_EXTS.has(ext),
      isDoubleExtension: isDoubleExtension(path),
      hasTraversal: path.includes('..') || path.startsWith('/'),
    }

    if (!isDir) {
      // Extract text/script entries (and a header peek for executables) — bounded, in-memory only.
      // Real-world archives can contain multi-hundred-MB entries; never pull
      // those fully into memory just to peek at a header or scan a script.
      const shouldReadContent = SCRIPT_EXTS.has(ext) || TEXT_EXTS.has(ext) || entry.isExecutable || ext === '.xml'
      const internalSize = (file as unknown as { _data?: { uncompressedSize?: number } })._data?.uncompressedSize ?? null
      const contentCap = SCRIPT_EXTS.has(ext) || TEXT_EXTS.has(ext) || ext === '.xml' ? 4 * 1024 * 1024 : 32 * 1024 * 1024
      if (shouldReadContent && internalSize !== null && internalSize > contentCap) {
        entry.size = internalSize
        totalUncompressed += internalSize
        skippedLargeEntries = true
      } else if (shouldReadContent) {
        try {
          const bytes = await file.async('uint8array')
          entry.size = bytes.length
          totalUncompressed += bytes.length
          if (bytes.length > 0) entry.magicLabel = detectMagicBytes(bytes).label
          if (path.toLowerCase().endsWith('androidmanifest.xml')) {
            const perms = extractApkPermissions(bytes)
            perms.dangerous.forEach((p) => apkDangerous.add(p))
            perms.other.forEach((p) => apkOther.add(p))
            seenManifest = true
          }
          if ((SCRIPT_EXTS.has(ext) || TEXT_EXTS.has(ext)) && looksLikeText(bytes) && bytes.length <= contentCap) {
            const text = decodeText(bytes)
            scriptFindings.push(...scanScriptText(text, path))
          }
        } catch {
          entry.size = internalSize
        }
      } else {
        // Size without full extraction where JSZip exposes it internally
        const internal = (file as unknown as { _data?: { uncompressedSize?: number } })._data
        if (internal?.uncompressedSize != null) {
          entry.size = internal.uncompressedSize
          totalUncompressed += internal.uncompressedSize
        }
      }
    }
    entries.push(entry)
  }

  const files = entries.filter((e) => !e.isDirectory)
  const nestedPayloads = files.filter(isNestedPayload)
  const isApk = files.some((e) => e.path.toLowerCase().endsWith('androidmanifest.xml'))
  const compressed = buffer.byteLength
  const ratio = compressed > 0 && totalUncompressed > 0 ? totalUncompressed / compressed : null

  const flags: string[] = []
  if (files.some((e) => e.isDoubleExtension)) flags.push('double-extension')
  if (nestedPayloads.length > 0) flags.push('nested-payloads')
  if (files.some((e) => e.hasTraversal)) flags.push('path-traversal')
  if (ratio !== null && ratio > 100 && totalUncompressed > 10 * 1024 * 1024) flags.push('zip-bomb-ratio')
  if (scriptFindings.length > 0) flags.push('embedded-script-findings')
  if (files.some((e) => e.depth > 4)) flags.push('deep-nesting')
  if (isApk) flags.push('android-apk')
  if (skippedLargeEntries) flags.push('large-entries-listed-not-extracted')
  const apkPermissions: ApkPermissions | undefined =
    isApk && seenManifest ? { dangerous: [...apkDangerous].sort(), other: [...apkOther].sort() } : undefined
  if (apkPermissions && apkPermissions.dangerous.length > 0) flags.push('apk-dangerous-permissions')

  return {
    format: isApk ? 'Android APK (ZIP container)' : 'ZIP Archive',
    entryCount: entries.length,
    fileCount: files.length,
    totalUncompressedSize: totalUncompressed,
    compressedSize: compressed,
    compressionRatio: ratio,
    entries,
    nestedPayloads,
    scriptFindings,
    isApk,
    apkPermissions,
    flags,
  }
}

export function isZipFileName(name: string): boolean {
  const ext = extensionOf(name)
  return ext === '.zip' || ext === '.apk' || ext === '.jar' || ext === '.ipa'
}
