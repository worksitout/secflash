// useUploadQueue: several files sent strictly one after another, never two at once (the server is
// small). Each file is waiting, held, uploading (with its share sent), done (with what `send` gave
// back), failed (with the reason) or refused before anything was sent. A failure doesn't stop the
// rest; retry puts a failed file back in line. stop() aborts the file being sent and leaves the
// rest unsent; leaving the page does the same.
// The server holds only a few files waiting for their scans, and its disk is small. Before a file
// is sent the queue asks (`room`) whether it fits: "never" refuses it at once with the server's
// sentence, "later" holds it without sending a byte and asks again after HOLD.ms, until it fits
// (or HOLD.tries are used up, when it fails with the server's reason). If the question itself
// fails, the file is sent anyway, and a server that answers it with HTTP 429 gets the same hold:
// the same file is sent again after HOLD.ms. stop() ends the wait.
// Uses: React, lib/utils (errorText). Used by: UploadBatch.
import { useCallback, useEffect, useRef, useState } from 'react'
import { errorText } from '@/lib/utils'

export type QueueState = 'waiting' | 'held' | 'uploading' | 'done' | 'failed' | 'refused'

/** How long a held file waits before it is sent again, and how often: half an hour in all. */
export const HOLD = { ms: 15_000, tries: 120 }

const serverFull = (err: unknown) => (err as { status?: unknown } | null)?.status === 429

/** Resolves after `ms`, or at once when `signal` aborts. */
function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve()
      return
    }
    const over = () => {
      clearTimeout(timer)
      signal.removeEventListener('abort', over)
      resolve()
    }
    const timer = setTimeout(over, ms)
    signal.addEventListener('abort', over)
  })
}

/** What the server says before a file is sent: it fits now, later (and what it waits for) or
 * never, with the reason as a sentence. */
export interface Room {
  fits: 'now' | 'later' | 'never'
  waits_for?: 'slot' | 'disk' | null
  reason: string
}

export interface QueueItem<T> {
  id: number
  file: File
  state: QueueState
  /** What a held file waits for; a file held by a 429 waits for a slot. */
  waitsFor?: 'slot' | 'disk'
  /** 0 to 1 while it is being sent. */
  progress: number
  /** Why it failed or was refused. */
  error: string
  result?: T
}

/** Sends one file; `onProgress` hears the share sent, `signal` stops it. */
export type SendOne<T> = (
  file: File,
  onProgress: (share: number) => void,
  signal: AbortSignal,
) => Promise<T>

export function useUploadQueue<T>(
  files: File[],
  send: SendOne<T>,
  /** Why a file can't be sent at all, or null: asked once per file, before the run. */
  check?: (file: File) => Promise<string | null>,
  /** Whether the server has room for the file: asked before each try, before a byte is sent. */
  room?: (file: File, signal: AbortSignal) => Promise<Room>,
) {
  const [items, setItems] = useState<QueueItem<T>[]>(() =>
    files.map((file, id) => ({ id, file, state: 'waiting', progress: 0, error: '' })),
  )
  const [running, setRunning] = useState(false)
  // The loop reads the list as it is now, not as it was when the run began (a retry joins it).
  const list = useRef(items)
  const busy = useRef(false)
  const stopper = useRef<AbortController | null>(null)
  const sender = useRef(send)
  const checker = useRef(check)
  const asker = useRef(room)
  useEffect(() => {
    sender.current = send
    checker.current = check
    asker.current = room
  })

  const patch = useCallback((id: number, change: Partial<QueueItem<T>>) => {
    list.current = list.current.map((i) => (i.id === id ? { ...i, ...change } : i))
    setItems(list.current)
  }, [])

  const run = useCallback(async () => {
    if (busy.current) return
    busy.current = true
    setRunning(true)
    const stop = new AbortController()
    stopper.current = stop
    const checked = new Set<number>()
    const held = new Map<number, number>() // how often each file was held back in this run
    /** Holds a file for one pause and puts it back in line; false when its tries are used up. */
    const hold = async (id: number, waitsFor: 'slot' | 'disk') => {
      const tried = held.get(id) ?? 0
      if (tried >= HOLD.tries) return false
      held.set(id, tried + 1)
      patch(id, { state: 'held', progress: 0, error: '', waitsFor })
      await pause(HOLD.ms, stop.signal)
      // Back in line, where it is the first: tried again next, or left unsent when stopped.
      patch(id, { state: 'waiting' })
      return true
    }
    try {
      for (;;) {
        const next = list.current.find((i) => i.state === 'waiting')
        if (!next || stop.signal.aborted) break
        if (!checked.has(next.id)) {
          checked.add(next.id)
          const refusal = (await checker.current?.(next.file)) ?? null
          if (stop.signal.aborted) break
          if (refusal) {
            patch(next.id, { state: 'refused', error: refusal })
            continue
          }
        }
        // No answer (an older server, the network): send it, and let a 429 hold it.
        const fit = (await asker.current?.(next.file, stop.signal).catch(() => null)) ?? null
        if (stop.signal.aborted) break
        if (fit?.fits === 'never') {
          patch(next.id, { state: 'refused', error: fit.reason })
          continue
        }
        if (fit?.fits === 'later') {
          if (!(await hold(next.id, fit.waits_for === 'disk' ? 'disk' : 'slot'))) {
            patch(next.id, { state: 'failed', progress: 0, error: fit.reason })
          }
          continue
        }
        patch(next.id, { state: 'uploading', progress: 0, error: '' })
        try {
          const result = await sender.current(
            next.file,
            (share) => patch(next.id, { progress: share }),
            stop.signal,
          )
          patch(next.id, { state: 'done', progress: 1, result })
        } catch (err) {
          if (stop.signal.aborted) {
            patch(next.id, { state: 'waiting', progress: 0 })
            break
          }
          if (serverFull(err) && (await hold(next.id, 'slot'))) continue
          patch(next.id, {
            state: 'failed',
            progress: 0,
            error: errorText(err, 'Could not upload this file'),
          })
        }
      }
    } finally {
      busy.current = false
      stopper.current = null
      setRunning(false)
    }
  }, [patch])

  const stop = useCallback(() => stopper.current?.abort(), [])
  // Leaving (the pop-up closed, another row opened) stops what is left.
  useEffect(() => stop, [stop])

  const retry = useCallback(
    (ids: number[]) => {
      for (const id of ids) {
        if (list.current.find((i) => i.id === id)?.state === 'failed') {
          patch(id, { state: 'waiting', error: '' })
        }
      }
      void run()
    },
    [patch, run],
  )

  return { items, running, start: run, retry, stop }
}
