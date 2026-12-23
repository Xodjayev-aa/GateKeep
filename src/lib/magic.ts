import type { MagicResult, MagicFormat } from './types'

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ')
    .toUpperCase()
}

function startsWith(bytes: Uint8Array, sig: number[], offset = 0): boolean {
  if (bytes.length < offset + sig.length) return false
  return sig.every((b, i) => bytes[offset + i] === b)
}

function printableRatio(bytes: Uint8Array, sample = 4096): number {
  const n = Math.min(bytes.length, sample)
  if (n === 0) return 0
  let printable = 0
  for (let i = 0; i < n; i++) {
    const b = bytes[i]
    if (b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b < 0x7f) || b >= 0x80) printable++
    // NUL and most control bytes count against text-likeness; high-bit bytes are tolerated
    // for UTF-8 text but the NUL check below is the real binary discriminator.
  }
  void printable
  let nul = 0
  for (let i = 0; i < n; i++) if (bytes[i] === 0) nul++
  return 1 - nul / n
}

const R: Record<MagicFormat, { label: string; family: string; detail: string }> = {
  pe: { label: 'Windows PE Executable (MZ)', family: 'pe', detail: 'DOS MZ header — Windows executable / DLL loader format.' },
  zip: { label: 'ZIP Archive (PK)', family: 'zip', detail: 'PK zip local-file header — ZIP / JAR / Office container.' },
  apk: { label: 'Android APK (ZIP container)', family: 'zip', detail: 'ZIP container carrying AndroidManifest — Android APK.' },
  elf: { label: 'ELF Binary (Linux)', family: 'elf', detail: 'ELF header — Linux / Unix executable or shared object.' },
  macho: { label: 'Mach-O Binary (macOS)', family: 'macho', detail: 'Mach-O header — macOS / iOS executable.' },
  'macho-fat': { label: 'Mach-O Universal / Fat Binary', family: 'macho', detail: 'Fat Mach-O header (CAFEBABE) — multiple architectures in one file.' },
  pdf: { label: 'PDF Document (%PDF)', family: 'pdf', detail: '%PDF header — portable document format.' },
  png: { label: 'PNG Image', family: 'png', detail: 'PNG signature.' },
  jpeg: { label: 'JPEG Image', family: 'jpeg', detail: 'JPEG SOI marker (FF D8 FF).' },
  gif: { label: 'GIF Image', family: 'gif', detail: 'GIF89a/87a header.' },
  rar: { label: 'RAR Archive', family: 'rar', detail: 'RAR archive signature.' },
  '7z': { label: '7-Zip Archive', family: 'zip', detail: '7-Zip archive signature.' },
  gzip: { label: 'GZIP Compressed Data', family: 'gzip', detail: 'GZIP header (1F 8B).' },
  dmg: { label: 'Apple Disk Image (DMG)', family: 'dmg', detail: 'DMG trailer ("koly") found at end of file.' },
  ole: { label: 'OLE / MSI Compound File', family: 'ole', detail: 'Compound File Binary header — legacy Office / MSI installer package.' },
  script: { label: 'Text Script (shebang)', family: 'script', detail: 'Starts with a #! shebang — interpreted script.' },
  text: { label: 'Plain Text', family: 'text', detail: 'No binary signature; content is predominantly printable text.' },
  unknown: { label: 'Unknown / No Known Signature', family: 'unknown', detail: 'First bytes match no known file signature.' },
}

export function detectMagicBytes(bytes: Uint8Array): MagicResult {
  const sig = bytesToHex(bytes.slice(0, 8))
  const make = (format: MagicFormat): MagicResult => ({ format, label: R[format].label, family: R[format].family, signatureHex: sig, detail: R[format].detail })

  if (bytes.length === 0) return make('unknown')
  if (startsWith(bytes, [0x4d, 0x5a])) return make('pe') // MZ
  if (startsWith(bytes, [0x50, 0x4b, 0x03, 0x04]) || startsWith(bytes, [0x50, 0x4b, 0x05, 0x06]) || startsWith(bytes, [0x50, 0x4b, 0x07, 0x08])) return make('zip')
  if (startsWith(bytes, [0x7f, 0x45, 0x4c, 0x46])) return make('elf') // ELF
  if (
    startsWith(bytes, [0xfe, 0xed, 0xfa, 0xce]) || startsWith(bytes, [0xce, 0xfa, 0xed, 0xfe]) ||
    startsWith(bytes, [0xfe, 0xed, 0xfa, 0xcf]) || startsWith(bytes, [0xcf, 0xfa, 0xed, 0xfe])
  ) return make('macho')
  if (startsWith(bytes, [0xca, 0xfe, 0xba, 0xbe]) || startsWith(bytes, [0xca, 0xfe, 0xba, 0xbf]) || startsWith(bytes, [0xbe, 0xba, 0xfe, 0xca])) return make('macho-fat')
  if (startsWith(bytes, [0x25, 0x50, 0x44, 0x46])) return make('pdf') // %PDF
  if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47])) return make('png')
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return make('jpeg')
  if (startsWith(bytes, [0x47, 0x49, 0x46, 0x38])) return make('gif') // GIF8
  if (startsWith(bytes, [0x52, 0x61, 0x72, 0x21])) return make('rar') // Rar!
  if (startsWith(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return make('7z')
  if (startsWith(bytes, [0x1f, 0x8b])) return make('gzip')
  if (startsWith(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return make('ole')
  if (startsWith(bytes, [0x23, 0x21])) return make('script') // #!
  // DMG: "koly" trailer block near the end of file
  if (bytes.length >= 512) {
    const tail = bytes.slice(bytes.length - 512)
    for (let i = 0; i + 3 < tail.length; i++) {
      if (tail[i] === 0x6b && tail[i + 1] === 0x6f && tail[i + 2] === 0x6c && tail[i + 3] === 0x79) return make('dmg')
    }
  }
  if (printableRatio(bytes) > 0.99 && !bytes.includes(0)) return make('text')
  // Heuristic text fallback: valid-ish text scripts (.ps1/.bat/.vbs/.sh) often have no shebang
  const head = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(0, 2048))
  if (/^[\s\S]{0,200}$/.test(head) && printableRatio(bytes) > 0.95) return make('text')
  return make('unknown')
}

export function shannonEntropy(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0
  // Sample at most 256 KiB with a stride so huge files stay fast.
  const MAX = 256 * 1024
  const stride = Math.max(1, Math.floor(bytes.length / MAX))
  const counts = new Uint32Array(256)
  let n = 0
  for (let i = 0; i < bytes.length; i += stride) {
    counts[bytes[i]]++
    n++
  }
  let entropy = 0
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue
    const p = counts[i] / n
    entropy -= p * Math.log2(p)
  }
  return Math.round(entropy * 1000) / 1000
}

export function extensionOf(name: string): string {
  const clean = name.split(/[\\/]/).pop() ?? name
  const idx = clean.lastIndexOf('.')
  if (idx <= 0) return ''
  return clean.slice(idx).toLowerCase()
}

const DOC_OR_IMAGE_EXTS = ['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.doc', '.docx', '.xls', '.xlsx', '.txt', '.mp3', '.mp4', '.mov', '.zip', '.rar', '.ppt', '.pptx']

export function isDoubleExtension(name: string): boolean {
  const clean = name.split(/[\\/]/).pop() ?? name
  const parts = clean.split('.')
  if (parts.length < 3) return false
  const mid = '.' + parts[parts.length - 2].toLowerCase()
  const last = '.' + parts[parts.length - 1].toLowerCase()
  const execOrScript = ['.exe', '.scr', '.msi', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.com', '.pif', '.jar', '.apk', '.dmg', '.zip']
  return DOC_OR_IMAGE_EXTS.includes(mid) && execOrScript.includes(last)
}

/** Expected magic family for a given extension, or null if no strong expectation. */
export function expectedFamilyForExtension(ext: string): string | null {
  const map: Record<string, string> = {
    '.exe': 'pe', '.dll': 'pe', '.scr': 'pe', '.com': 'pe', '.sys': 'pe',
    '.msi': 'ole',
    '.zip': 'zip', '.apk': 'zip', '.jar': 'zip', '.docx': 'zip', '.xlsx': 'zip', '.pptx': 'zip', '.ipa': 'zip', '.whl': 'zip', '.egg': 'zip',
    '.pdf': 'pdf',
    '.png': 'png', '.jpg': 'jpeg', '.jpeg': 'jpeg', '.gif': 'gif',
    '.elf': 'elf', '.so': 'elf',
    '.dmg': 'dmg', '.iso': 'dmg',
    '.rar': 'rar', '.7z': 'zip',
    '.gz': 'gzip', '.tgz': 'gzip',
    '.doc': 'ole', '.xls': 'ole', '.ppt': 'ole',
    '.bat': 'text', '.cmd': 'text', '.ps1': 'text', '.vbs': 'text', '.vbe': 'text', '.js': 'text', '.sh': 'text', '.txt': 'text', '.html': 'text', '.htm': 'text', '.py': 'text', '.rb': 'text', '.pl': 'text',
    '.app': 'macho',
  }
  return map[ext.toLowerCase()] ?? null
}

/** Returns true when detected content plausibly belongs to the declared extension. */
export function extensionMatchesMagic(ext: string, family: string, format: MagicFormat): boolean {
  const expected = expectedFamilyForExtension(ext)
  if (!expected) return true
  if (expected === family) return true
  // ZIP-family documents (docx/xlsx) share PK; 7z maps to zip family above. DMG ISO exception:
  if (ext.toLowerCase() === '.dmg' && (family === 'macho' || family === 'unknown')) return true
  if (expected === 'text' && (family === 'script' || family === 'text')) return true
  if (expected === 'zip' && family === 'zip') return true
  void format
  return false
}
