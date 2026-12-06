// AddAppButton + AddAppDialog: the one "Add app" pop-up. Five rows, one under the other: Site and
// repo (an address and its GitHub repo, one app with the site checks and the code scan), Site only
// (an address), Repo only (a GitHub repo with no website: only the code scan runs on it), Repo zip
// (the repo uploaded as a zip, for code that isn't on GitHub) and Mobile build (an .apk or .ipa
// file). Picking a row opens its form in place, one at a time, with the other rows still there to
// switch to; the opened form's first field gets the cursor. The two GitHub rows say when GitHub
// isn't connected (their form then starts with the token step, in place) and are admins only (the
// API keeps linking a repo an admin's setting). While several zips are going up one after another,
// the other rows are held shut and closing the pop-up asks first: "Stop and close" stops the file
// being sent and leaves the rest unsent.
// Uses: AddAppForm (the three forms), UploadForm, ConfirmDialog, GithubKeyStep
// (useGithubConnected), AdminOnly (useIsAdmin), ui/dialog, ui/button.
// Used by: Apps page, Home, CommandBar (Ctrl+K "Add app").
import {
  ChevronDown,
  FileArchive,
  GitBranch,
  Globe,
  Layers,
  type LucideIcon,
  Plus,
  Smartphone,
} from 'lucide-react'
import { type ReactNode, useCallback, useEffect, useRef, useState } from 'react'
import { AddAppForm, RepoOnlyForm, SiteRepoForm } from '@/components/AddAppForm'
import { useIsAdmin } from '@/components/AdminOnly'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { useGithubConnected } from '@/components/GithubKeyStep'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { UploadForm } from '@/components/UploadForm'
import { cn } from '@/lib/utils'

type Kind = 'both' | 'site' | 'repo' | 'zip' | 'build'

const ROWS: { kind: Kind; icon: LucideIcon; label: string; github?: boolean }[] = [
  { kind: 'both', icon: Layers, label: 'Site and repo', github: true },
  { kind: 'site', icon: Globe, label: 'Site only' },
  { kind: 'repo', icon: GitBranch, label: 'Repo only', github: true },
  { kind: 'zip', icon: FileArchive, label: 'Repo zip' },
  { kind: 'build', icon: Smartphone, label: 'Mobile build' },
]

export function AddAppButton({ variant = 'default' }: { variant?: 'default' | 'secondary' }) {
  const [open, setOpen] = useState(false)
  // Bumped on each open so the pop-up starts with every row closed again.
  const [seq, setSeq] = useState(0)
  return (
    <>
      <Button
        variant={variant}
        onClick={() => {
          setSeq((s) => s + 1)
          setOpen(true)
        }}
      >
        <Plus /> Add app
      </Button>
      <AddAppDialog key={seq} open={open} onOpenChange={setOpen} />
    </>
  )
}

export function AddAppDialog({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  // Set while several uploads are going: it stops them.
  const stop = useRef<(() => void) | null>(null)
  const [asking, setAsking] = useState(false)
  const onRunning = useCallback((stopper: (() => void) | null) => {
    stop.current = stopper
    if (!stopper) setAsking(false)
  }, [])
  const change = (next: boolean) => {
    if (!next && stop.current) setAsking(true)
    else onOpenChange(next)
  }
  return (
    <Dialog open={open} onOpenChange={change}>
      {/* Pinned near the top, not centred, so the title and rows stay put when a row opens; a
          tall form scrolls inside the pop-up instead of running off the screen. */}
      <DialogContent
        className="top-[8vh] max-h-[84vh] max-w-lg translate-y-0 overflow-y-auto"
        aria-describedby={undefined}
      >
        <AddAppSteps onDone={() => change(false)} onRunning={onRunning} />
      </DialogContent>
      <ConfirmDialog
        open={asking}
        onOpenChange={setAsking}
        title="Stop the uploads?"
        description="Files are still going up. Stopping ends the one being sent now and leaves the rest unsent. Apps already made stay."
        confirm="Stop and close"
        onConfirm={() => {
          stop.current?.()
          stop.current = null
          setAsking(false)
          onOpenChange(false)
        }}
      />
    </Dialog>
  )
}

/** The opened row's form. Puts the cursor in its first field once, when the row opens. */
function Panel({
  id,
  labelledBy,
  children,
}: {
  id: string
  labelledBy: string
  children: ReactNode
}) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    ref.current
      ?.querySelector<HTMLElement>(
        'input:not([type="file"]):not([disabled]), button:not([disabled]), textarea',
      )
      ?.focus()
  }, [])
  return (
    // Indented to the row's words, past the icon column, so the form reads as that row's.
    <div
      ref={ref}
      id={id}
      role="region"
      aria-labelledby={labelledBy}
      className="pt-1 pr-4 pb-5 pl-12"
    >
      {children}
    </div>
  )
}

export function AddAppSteps({
  onDone,
  onRunning,
}: {
  onDone: () => void
  /** Several uploads going up: a way to stop them, or null once they aren't. */
  onRunning?: (stop: (() => void) | null) => void
}) {
  const [kind, setKind] = useState<Kind | null>(null)
  // While files are going up the rows stay as they are: switching would drop the upload.
  const [busy, setBusy] = useState(false)
  const running = useCallback(
    (stop: (() => void) | null) => {
      setBusy(stop !== null)
      onRunning?.(stop)
    },
    [onRunning],
  )
  const admin = useIsAdmin()
  const github = useGithubConnected()
  const heads = useRef<(HTMLButtonElement | null)[]>([])

  function form(of: Kind) {
    if (of === 'both') return <SiteRepoForm onDone={onDone} />
    if (of === 'site') return <AddAppForm onDone={onDone} />
    if (of === 'repo') return <RepoOnlyForm onDone={onDone} />
    return (
      <UploadForm kind={of === 'zip' ? 'repo_zip' : 'build'} onDone={onDone} onRunning={running} />
    )
  }

  /** Up and Down move between the rows that can be opened; Home and End go to the ends. */
  function onKeyDown(e: React.KeyboardEvent, at: number) {
    const open = heads.current.filter((b): b is HTMLButtonElement => !!b && !b.disabled)
    const i = open.indexOf(heads.current[at] as HTMLButtonElement)
    const to =
      e.key === 'ArrowDown'
        ? open[i + 1]
        : e.key === 'ArrowUp'
          ? open[i - 1]
          : e.key === 'Home'
            ? open[0]
            : e.key === 'End'
              ? open[open.length - 1]
              : undefined
    if (!to) return
    e.preventDefault()
    to.focus()
  }

  return (
    <div className="space-y-4">
      <DialogTitle>Add app</DialogTitle>
      <div className="divide-y divide-line rounded-md border border-line">
        {ROWS.map(({ kind: row, icon: Icon, label, github: needsGithub }, at) => {
          const locked = Boolean(needsGithub) && !admin
          const note = !needsGithub
            ? undefined
            : locked
              ? 'Admins only'
              : !github.loading && !github.connected
                ? 'GitHub isn’t connected'
                : undefined
          const open = kind === row
          return (
            <div key={row}>
              <button
                ref={(el) => {
                  heads.current[at] = el
                }}
                type="button"
                id={`add-row-${row}`}
                aria-expanded={open}
                aria-controls={open ? `add-panel-${row}` : undefined}
                disabled={locked || (busy && !open)}
                onClick={() => !busy && setKind(open ? null : row)}
                onKeyDown={(e) => onKeyDown(e, at)}
                className={cn(
                  'flex h-12 w-full items-center gap-3 px-4 text-left',
                  at === 0 && 'rounded-t-md',
                  at === ROWS.length - 1 && !open && 'rounded-b-md',
                  locked || (busy && !open)
                    ? 'cursor-not-allowed opacity-55'
                    : 'cursor-pointer focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus',
                  !locked && !busy && !open && 'hover:bg-hover',
                )}
              >
                <Icon
                  className={cn('size-5 shrink-0', open ? 'text-fg' : 'text-muted')}
                  aria-hidden
                />
                <span className="font-medium">{label}</span>
                {note && <span className="ml-auto text-xs text-muted">{note}</span>}
                <ChevronDown
                  className={cn(
                    'size-4 shrink-0 text-muted transition-transform',
                    !note && 'ml-auto',
                    open && 'rotate-180',
                  )}
                  aria-hidden
                />
              </button>
              {open && (
                <Panel id={`add-panel-${row}`} labelledBy={`add-row-${row}`}>
                  {form(row)}
                </Panel>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
