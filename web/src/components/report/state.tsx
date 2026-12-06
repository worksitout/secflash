// Shared report state that many rows read but few change, kept out of React props so one change
// re-renders only the rows it touches: which finding's panel is open (one at a time), which one was
// just jumped to (a brief highlight) and which rows were just marked as expected, plus whether the
// page is being printed (every body is rendered then, so Print and Ctrl+P show them all; otherwise
// only the open panel has one). The PDF's print page prints from the start (printAlways), and
// for a large report writes out only the findings the server picked.
// Uses: react, react-dom (flushSync). Used by: pages/reports/ReportPage, pages/render/RenderPage,
// report (FindingRow, ReportSheet, CompactReport, ReportHead, ReportBottom, ReportExportMenu).
import { createContext, useContext, useEffect, useState, useSyncExternalStore } from 'react'
import { flushSync } from 'react-dom'

type Listener = () => void

/** A tiny store for one value (the open row, the highlighted row, printing). */
export class Store<T> {
  private value: T
  private listeners = new Set<Listener>()
  constructor(initial: T) {
    this.value = initial
  }
  get = () => this.value
  set = (v: T) => {
    if (Object.is(v, this.value)) return
    this.value = v
    this.listeners.forEach((l) => l())
  }
  subscribe = (l: Listener) => {
    this.listeners.add(l)
    return () => {
      this.listeners.delete(l)
    }
  }
}

export type KeyStore = Store<string | null>
export type KeySetStore = Store<ReadonlySet<string>>

interface ReportState {
  open: KeyStore
  flash: KeyStore
  /** Rows marked as expected on this page: they leave the list at once, and Undo brings them back. */
  gone: KeySetStore
}

const Ctx = createContext<ReportState | null>(null)
const printing = new Store(false)

export function ReportStateProvider({ children }: { children: React.ReactNode }) {
  const [state] = useState<ReportState>(() => ({
    open: new Store<string | null>(null),
    flash: new Store<string | null>(null),
    gone: new Store<ReadonlySet<string>>(new Set()),
  }))
  useEffect(() => {
    const before = () => flushSync(() => printing.set(true))
    const after = () => printing.set(false)
    window.addEventListener('beforeprint', before)
    window.addEventListener('afterprint', after)
    return () => {
      window.removeEventListener('beforeprint', before)
      window.removeEventListener('afterprint', after)
    }
  }, [])
  return <Ctx.Provider value={state}>{children}</Ctx.Provider>
}

export function useReportState(): ReportState {
  const s = useContext(Ctx)
  if (!s) throw new Error('useReportState needs a ReportStateProvider')
  return s
}

/** True while this key is the store's value; re-renders only when that flips. */
export function useIs(store: KeyStore, key: string): boolean {
  const is = () => store.get() === key
  return useSyncExternalStore(store.subscribe, is, is)
}

/** True while this row is marked gone; re-renders only when that flips. */
export function useGone(store: KeySetStore, key: string): boolean {
  const is = () => store.get().has(key)
  return useSyncExternalStore(store.subscribe, is, is)
}

export function setRowGone(store: KeySetStore, key: string, gone: boolean) {
  const next = new Set(store.get())
  if (gone) next.add(key)
  else next.delete(key)
  store.set(next)
}

/** Print the page with every finding body rendered (Export, Print). */
export function printReport() {
  flushSync(() => printing.set(true))
  window.print()
}

// A large report's PDF writes out only its worst findings (the server picks them); null: all.
const detailed = new Store<ReadonlySet<string> | null>(null)

/** The PDF's print page: every finding body is rendered from the start (nothing "starts
 * printing" there), limited to `keys` when the report is too large to write out whole. */
export function printAlways(keys: readonly string[] | null) {
  detailed.set(keys ? new Set(keys) : null)
  printing.set(true)
}

function subscribePrint(l: Listener) {
  const off = [printing.subscribe(l), detailed.subscribe(l)]
  return () => off.forEach((f) => f())
}

/** Whether this row's full body is rendered under it: while printing (Ctrl+P, Print, the PDF),
 * unless a large report's PDF lists this row by title only. */
export function usePrintsBody(key: string): boolean {
  const is = () => printing.get() && (detailed.get()?.has(key) ?? true)
  return useSyncExternalStore(subscribePrint, is, is)
}
