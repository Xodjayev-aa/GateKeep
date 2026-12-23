import type { FileReport } from './types'
import { inspectFileBuffer } from './inspectFile'
import InspectWorker from '../workers/inspect.worker.ts?worker'

interface WorkerResponse {
  id: string
  ok: boolean
  report?: FileReport
  error?: string
}

/**
 * Runs file inspection inside a Web Worker (hashing + JSZip stay off the UI thread).
 * Falls back to main-thread inspection if the worker can't start or times out —
 * the analysis engine is identical either way, nothing ever leaves the device.
 */
export async function inspectFileInWorker(file: File | Blob, name: string, workerStatus: (s: string) => void): Promise<FileReport> {
  const buffer = await file.arrayBuffer()
  const id = `w-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
  try {
    workerStatus('Web Worker: hashing, reading magic bytes, unpacking archives…')
    const report = await runWorker(id, name, buffer.slice(0))
    workerStatus('Web Worker: complete')
    return report
  } catch (e) {
    workerStatus(`Worker unavailable (${e instanceof Error ? e.message : 'error'}) — inspected on main thread instead. Nothing was uploaded.`)
    return inspectFileBuffer(name, buffer, 'local')
  }
}

function runWorker(id: string, name: string, buffer: ArrayBuffer): Promise<FileReport> {
  return new Promise<FileReport>((resolve, reject) => {
    let worker: Worker
    try {
      worker = new InspectWorker()
    } catch (e) {
      reject(e instanceof Error ? e : new Error('Worker construction failed'))
      return
    }
    const timer = setTimeout(() => {
      cleanup()
      reject(new Error('Worker timed out after 25s'))
    }, 25000)
    const cleanup = () => {
      clearTimeout(timer)
      worker.removeEventListener('message', onMsg)
      worker.removeEventListener('error', onErr)
      worker.terminate()
    }
    const onMsg = (event: MessageEvent<WorkerResponse>) => {
      if (event.data.id !== id) return
      cleanup()
      if (event.data.ok && event.data.report) resolve(event.data.report)
      else reject(new Error(event.data.error ?? 'Worker inspection failed'))
    }
    const onErr = () => {
      cleanup()
      reject(new Error('Worker crashed'))
    }
    worker.addEventListener('message', onMsg)
    worker.addEventListener('error', onErr)
    worker.postMessage({ id, type: 'inspect-file', name, buffer, source: 'local' }, [buffer])
  })
}
