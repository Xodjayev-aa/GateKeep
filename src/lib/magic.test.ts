import { describe, it, expect } from 'vitest'
import { detectMagicBytes, shannonEntropy, extensionMatchesMagic, isDoubleExtension, extensionOf } from './magic'

const u8 = (arr: number[]) => new Uint8Array(arr)

describe('detectMagicBytes', () => {
  it('detects PE/EXE via MZ', () => {
    const r = detectMagicBytes(u8([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]))
    expect(r.format).toBe('pe')
    expect(r.family).toBe('pe')
  })
  it('detects ZIP via PK', () => {
    expect(detectMagicBytes(u8([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00])).format).toBe('zip')
  })
  it('detects ELF', () => {
    expect(detectMagicBytes(u8([0x7f, 0x45, 0x4c, 0x46, 0x02])).format).toBe('elf')
  })
  it('detects Mach-O 64 and Fat', () => {
    expect(detectMagicBytes(u8([0xfe, 0xed, 0xfa, 0xcf])).format).toBe('macho')
    expect(detectMagicBytes(u8([0xcf, 0xfa, 0xed, 0xfe])).format).toBe('macho')
    expect(detectMagicBytes(u8([0xca, 0xfe, 0xba, 0xbe])).format).toBe('macho-fat')
  })
  it('detects PDF, PNG, JPEG', () => {
    expect(detectMagicBytes(u8([0x25, 0x50, 0x44, 0x46, 0x2d])).format).toBe('pdf')
    expect(detectMagicBytes(u8([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a])).format).toBe('png')
    expect(detectMagicBytes(u8([0xff, 0xd8, 0xff, 0xe0])).format).toBe('jpeg')
  })
  it('detects OLE/MSI (D0CF11E0)', () => {
    expect(detectMagicBytes(u8([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])).format).toBe('ole')
  })
  it('detects shebang scripts and plain text', () => {
    const script = new TextEncoder().encode('#!/bin/bash\necho hi\n')
    expect(detectMagicBytes(script).format).toBe('script')
    const text = new TextEncoder().encode('hello gatekeep\njust text\n')
    expect(detectMagicBytes(text).format).toBe('text')
  })
  it('returns unknown for empty / random binary', () => {
    expect(detectMagicBytes(new Uint8Array(0)).format).toBe('unknown')
    expect(detectMagicBytes(u8([0x00, 0x01, 0x02, 0x03, 0x00, 0x99])).family).toBe('unknown')
  })
  it('exports a readable hex signature', () => {
    expect(detectMagicBytes(u8([0x4d, 0x5a, 0x90, 0x00])).signatureHex).toContain('4D 5A')
  })
})

describe('extension spoofing helpers', () => {
  it('flags PE bytes named .png as mismatch', () => {
    const r = detectMagicBytes(u8([0x4d, 0x5a, 0x90, 0x00]))
    expect(extensionMatchesMagic('.png', r.family, r.format)).toBe(false)
    expect(extensionMatchesMagic('.exe', r.family, r.format)).toBe(true)
  })
  it('accepts ZIP bytes for .apk and .zip', () => {
    expect(extensionMatchesMagic('.apk', 'zip', 'zip')).toBe(true)
    expect(extensionMatchesMagic('.zip', 'zip', 'zip')).toBe(true)
    expect(extensionMatchesMagic('.pdf', 'zip', 'zip')).toBe(false)
  })
  it('detects double extensions used for disguise', () => {
    expect(isDoubleExtension('Invoice.pdf.exe')).toBe(true)
    expect(isDoubleExtension('photo.jpg.vbs')).toBe(true)
    expect(isDoubleExtension('Flight_Itinerary.pdf.zip')).toBe(true)
    expect(isDoubleExtension('report.pdf')).toBe(false)
    expect(isDoubleExtension('archive.tar.gz')).toBe(false)
  })
  it('extensionOf is case-insensitive and path-safe', () => {
    expect(extensionOf('C:\\fake\\Setup.EXE')).toBe('.exe')
    expect(extensionOf('noext')).toBe('')
  })
})

describe('shannonEntropy', () => {
  it('is 0 for constant bytes and high for uniform noise', () => {
    expect(shannonEntropy(new Uint8Array(1000).fill(7))).toBe(0)
    const noise = new Uint8Array(8192)
    for (let i = 0; i < noise.length; i++) noise[i] = (i * 37 + 11) % 256
    expect(shannonEntropy(noise)).toBeGreaterThan(7.5)
  })
})
