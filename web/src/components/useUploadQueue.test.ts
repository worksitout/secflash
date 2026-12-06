// Tests for a batch larger than the server takes at once: a file the server answers with HTTP 429
// ("files are already waiting") is held and sent again after a pause, not failed; the files after
// it wait their turn; stopping ends the wait and sends nothing more; and a server that stays full
// fails the file with its reason once the tries are used up. Any other error still fails at once.
// And for the question asked before a file is sent: "later" holds the file without sending a byte
// and asks again, "never" refuses it with the server's sentence, a question that fails sends the
// file anyway, and a server that never has room fails the file without ever sending it.
// Uses: vitest, @testing-library/react, api/client (ApiError), useUploadQueue. Used by: `pnpm test`.
import { act, renderHook, waitFor } from '@testing-library/react'
import { ApiError } from '@/api/client'
import { HOLD, type Room, type SendOne, useUploadQueue } from './useUploadQueue'

const FULL = '5 uploaded files are already waiting for their scans.'
const file = (name: string) => new File(['x'], name)
const FILES = [file('a.zip'), file('b.zip'), file('c.zip')]
const saved = { ...HOLD }

/** A server with `room` free slots: a file over that is answered 429 until `free()` makes room. */
function server(room: number) {
  const calls: string[] = []
  const send: SendOne<string> = (f, _progress, signal) => {
    calls.push(f.name)
    if (signal.aborted) return Promise.reject(new ApiError(0, 'The upload was stopped.'))
    if (room <= 0) return Promise.reject(new ApiError(429, FULL))
    room -= 1
    return Promise.resolve(f.name)
  }
  return { calls, send, free: (slots: number) => (room += slots) }
}

const states = (items: { state: string }[]) => items.map((i) => i.state)

afterEach(() => Object.assign(HOLD, saved))

describe('a file the server has no room for', () => {
  it('is held, sent again after the pause, and the rest follow in order', async () => {
    HOLD.ms = 20
    const api = server(1)
    const { result } = renderHook(() => useUploadQueue(FILES, api.send))
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)).toEqual(['done', 'held', 'waiting']))
    expect(result.current.running).toBe(true)
    expect(result.current.items[1].error).toBe('')
    // Still full a few tries later: the same file again each time, never the one after it.
    await waitFor(() => expect(api.calls.length).toBeGreaterThanOrEqual(4))
    expect(new Set(api.calls.slice(1))).toEqual(new Set(['b.zip']))
    act(() => void api.free(2))
    await waitFor(() => expect(states(result.current.items)).toEqual(['done', 'done', 'done']))
    expect(api.calls.at(-1)).toBe('c.zip')
    expect(result.current.items.map((i) => i.result)).toEqual(['a.zip', 'b.zip', 'c.zip'])
    expect(result.current.running).toBe(false)
  })

  it('doesn’t ask again before the pause is over', async () => {
    HOLD.ms = 60_000
    const api = server(0)
    const { result } = renderHook(() => useUploadQueue(FILES, api.send))
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)[0]).toBe('held'))
    await new Promise((r) => setTimeout(r, 60))
    expect(api.calls).toEqual(['a.zip'])
    act(() => result.current.stop())
  })

  it('stops while it waits: the file goes back to waiting and nothing more is sent', async () => {
    HOLD.ms = 60_000
    const api = server(0)
    const { result } = renderHook(() => useUploadQueue(FILES, api.send))
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)[0]).toBe('held'))
    act(() => result.current.stop())
    await waitFor(() => expect(result.current.running).toBe(false))
    expect(states(result.current.items)).toEqual(['waiting', 'waiting', 'waiting'])
    api.free(3)
    await new Promise((r) => setTimeout(r, 30))
    expect(api.calls).toEqual(['a.zip'])
  })

  it('fails with the server’s reason once the tries are used up, and the rest still go', async () => {
    Object.assign(HOLD, { ms: 1, tries: 2 })
    const api = server(0)
    const { result } = renderHook(() => useUploadQueue(FILES.slice(0, 2), api.send))
    act(() => void result.current.start())
    await waitFor(() => expect(result.current.running).toBe(false))
    expect(states(result.current.items)).toEqual(['failed', 'failed'])
    expect(result.current.items[0].error).toBe(FULL)
    expect(api.calls).toEqual(['a.zip', 'a.zip', 'a.zip', 'b.zip', 'b.zip', 'b.zip'])
  })

  it('fails at once on any other error', async () => {
    const send: SendOne<string> = () => Promise.reject(new ApiError(422, 'This zip is damaged.'))
    const { result } = renderHook(() => useUploadQueue(FILES.slice(0, 1), send))
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)).toEqual(['failed']))
    expect(result.current.items[0].error).toBe('This zip is damaged.')
  })
})

const NOW: Room = { fits: 'now', waits_for: null, reason: '' }
const NO_SLOT: Room = { fits: 'later', waits_for: 'slot', reason: FULL }
const NO_DISK: Room = {
  fits: 'later',
  waits_for: 'disk',
  reason: 'The server’s disk has too little free space for this file right now.',
}
const TOO_BIG: Room = {
  fits: 'never',
  waits_for: null,
  reason: 'This file is too large for this server: its disk holds 10 GB in all.',
}

/** A server that is asked first: `answers` are given in order, the last one for good. */
function asked(answers: Room[]) {
  const asks: string[] = []
  const calls: string[] = []
  const room = (f: File) => {
    asks.push(f.name)
    return Promise.resolve(answers.length > 1 ? (answers.shift() as Room) : answers[0])
  }
  const send: SendOne<string> = (f) => {
    calls.push(f.name)
    return Promise.resolve(f.name)
  }
  return { asks, calls, room, send }
}

describe('asking for room before a file is sent', () => {
  it('holds a file that fits later without sending it, and sends it once there is room', async () => {
    HOLD.ms = 20
    const api = asked([NOW])
    let full = true
    const room = (f: File) => (f.name === 'b.zip' && full ? Promise.resolve(NO_SLOT) : api.room(f))
    const { result } = renderHook(() => useUploadQueue(FILES, api.send, undefined, room))
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)).toEqual(['done', 'held', 'waiting']))
    expect(result.current.items[1]).toMatchObject({ waitsFor: 'slot', error: '' })
    // Still full a few pauses later: b.zip was asked about, never sent, and c.zip waits behind it.
    await new Promise((r) => setTimeout(r, 90))
    expect(api.calls).toEqual(['a.zip'])
    expect(states(result.current.items)).toEqual(['done', 'held', 'waiting'])
    full = false
    await waitFor(() => expect(states(result.current.items)).toEqual(['done', 'done', 'done']))
    expect(api.calls).toEqual(['a.zip', 'b.zip', 'c.zip'])
    expect(api.asks).toEqual(['a.zip', 'b.zip', 'c.zip'])
    expect(result.current.running).toBe(false)
  })

  it('says when a file waits for disk space, and stopping sends nothing', async () => {
    HOLD.ms = 60_000
    const api = asked([NO_DISK])
    const { result } = renderHook(() => useUploadQueue(FILES, api.send, undefined, api.room))
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)[0]).toBe('held'))
    expect(result.current.items[0].waitsFor).toBe('disk')
    act(() => result.current.stop())
    await waitFor(() => expect(result.current.running).toBe(false))
    expect(states(result.current.items)).toEqual(['waiting', 'waiting', 'waiting'])
    expect(api.calls).toEqual([])
  })

  it('refuses a file that can never fit with the server’s sentence, and sends the rest', async () => {
    const api = asked([TOO_BIG, NOW])
    const { result } = renderHook(() => useUploadQueue(FILES, api.send, undefined, api.room))
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)).toEqual(['refused', 'done', 'done']))
    expect(result.current.items[0].error).toBe(TOO_BIG.reason)
    expect(api.calls).toEqual(['b.zip', 'c.zip'])
    expect(api.asks).toEqual(['a.zip', 'b.zip', 'c.zip'])
  })

  it('fails the file with the server’s reason when room never comes, without sending it', async () => {
    Object.assign(HOLD, { ms: 1, tries: 2 })
    const api = asked([NO_SLOT])
    const { result } = renderHook(() =>
      useUploadQueue(FILES.slice(0, 1), api.send, undefined, api.room),
    )
    act(() => void result.current.start())
    await waitFor(() => expect(result.current.running).toBe(false))
    expect(states(result.current.items)).toEqual(['failed'])
    expect(result.current.items[0].error).toBe(FULL)
    expect(api.asks).toHaveLength(3)
    expect(api.calls).toEqual([])
  })

  it('sends the file anyway when the question fails, and a 429 still holds it', async () => {
    HOLD.ms = 20
    const api = server(1)
    const room = () => Promise.reject(new ApiError(404, 'Not Found'))
    const { result } = renderHook(() =>
      useUploadQueue(FILES.slice(0, 2), api.send, undefined, room),
    )
    act(() => void result.current.start())
    await waitFor(() => expect(states(result.current.items)).toEqual(['done', 'held']))
    act(() => void api.free(1))
    await waitFor(() => expect(states(result.current.items)).toEqual(['done', 'done']))
  })
})
