/// <reference lib="webworker" />
import { inspectFileBuffer } from '../lib/inspectFile'

interface InspectRequest {
  id: string
  type: 'inspect-file'
  name: string
  buffer: ArrayBuffer
  source?: 'local' | 'preset'
}

self.onmessage = async (event: MessageEvent<InspectRequest>) => {
  const { id, type, name, buffer, source } = event.data
  if (type !== 'inspect-file') return
  try {
    const report = await inspectFileBuffer(name, buffer, source ?? 'local')
    const msg = { id, ok: true, report }
    ;(self as unknown as Worker).postMessage(msg)
  } catch (err) {
    const msg = { id, ok: false, error: err instanceof Error ? err.message : 'Worker inspection failed.' }
    ;(self as unknown as Worker).postMessage(msg)
  }
}

export {}
