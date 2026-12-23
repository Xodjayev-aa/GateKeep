import JSZip from 'jszip'
import type { ArchiveEntry, ArchiveReport, ScriptFinding } from './types'
import { extensionOf, isDoubleExtension, detectMagicBytes } from './magic'
import { scanScriptText, decodeText, looksLikeText } from './scriptScan'

export const EXECUTABLE_EXTS = new Set(['.exe', '.scr', '.msi', '.dll', '.com', '.pif', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.jar', '.apk', '.dmg', '.sh', '.elf', '.so', '.bin', '.app', '.lnk'])
export const SCRIPT_EXTS = new Set(['.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.sh', '.py', '.rb', '.pl', '.hta'])
const TEXT_EXTS = new Set(['.txt', '.md', '.json', '.xml', '.html', '.htm', '.ini', '.cfg', '.log', '.csv', '.yaml', '.yml', '.toml'])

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
    flags,
  }
}

export function isZipFileName(name: string): boolean {
  const ext = extensionOf(name)
  return ext === '.zip' || ext === '.apk' || ext === '.jar' || ext === '.ipa'
}
