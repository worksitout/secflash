// Unsaved changes: each settings block reports whether it holds edits it hasn't saved
// (useUnsaved), and UnsavedGuard, around the page, asks before leaving while any does: in the app
// (react-router's useBlocker; needs the data router in App.tsx) and on reload or closing the tab
// (beforeunload). Moving within the page (hash, query) is never blocked, nor a navigation sent
// with LEAVE_ANYWAY as its state (after Delete app, there is nothing left to save).
// Uses: react, react-router (useBlocker), ConfirmDialog. Used by: AppSettingsPage and its blocks.
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { type BlockerFunction, useBlocker } from 'react-router'
import { ConfirmDialog } from '@/components/ConfirmDialog'

type Report = (name: string, dirty: boolean) => void

/** navigate(to, { state: LEAVE_ANYWAY }) skips the guard. */
export const LEAVE_ANYWAY = { leaveAnyway: true }

const UnsavedContext = createContext<Report | null>(null)

/** Tell the guard whether this block (named as on screen) has edits it hasn't saved. */
export function useUnsaved(name: string, dirty: boolean) {
  const report = useContext(UnsavedContext)
  useEffect(() => {
    report?.(name, dirty)
    return () => report?.(name, false)
  }, [report, name, dirty])
}

/** ["Name"] -> "Name"; ["Name", "Pages", "Scope"] -> "Name, Pages and Scope". */
export function listNames(names: string[]): string {
  if (names.length <= 1) return names[0] ?? ''
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`
}

export function UnsavedGuard({ children }: { children: React.ReactNode }) {
  const [dirty, setDirty] = useState<string[]>([])
  const report = useCallback<Report>((name, isDirty) => {
    setDirty((cur) => {
      const has = cur.includes(name)
      if (isDirty === has) return cur
      return isDirty ? [...cur, name] : cur.filter((n) => n !== name)
    })
  }, [])
  const any = dirty.length > 0

  const blocker = useBlocker(
    useCallback<BlockerFunction>(
      ({ currentLocation, nextLocation }) =>
        any &&
        currentLocation.pathname !== nextLocation.pathname &&
        !(nextLocation.state as { leaveAnyway?: boolean } | null)?.leaveAnyway,
      [any],
    ),
  )

  useEffect(() => {
    if (!any) return
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      // Older browsers need returnValue set to show their own "leave site?" prompt.
      e.returnValue = ''
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [any])

  const names = useMemo(() => listNames(dirty), [dirty])

  return (
    <UnsavedContext.Provider value={report}>
      {children}
      <ConfirmDialog
        open={blocker.state === 'blocked'}
        onOpenChange={(open) => {
          if (!open && blocker.state === 'blocked') blocker.reset()
        }}
        title="Leave without saving?"
        description={`${names || 'Some settings'} ${dirty.length === 1 ? 'has' : 'have'} changes that aren't saved. Leaving drops them.`}
        confirm="Leave page"
        onConfirm={() => blocker.state === 'blocked' && blocker.proceed()}
      />
    </UnsavedContext.Provider>
  )
}
