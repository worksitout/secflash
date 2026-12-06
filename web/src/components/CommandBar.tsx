// CommandBar: the Ctrl+K / Cmd+K command bar, on every dashboard page (the docs keep their own
// search on the same keys). A dialog with a search box over one list (cmdk: a combobox and a
// listbox, arrow keys, Enter, Esc). Jump to an app or one of its pages, an issue (by title or SF
// code, searched on the server as you type), a recent report (running or finished), a Settings
// section or a docs page; or run an action: New report (for the app you are in), Add app, Send
// test alert (admins). With an empty box it shows the actions, the current app's pages, apps,
// pages and the newest issues and reports; the rest appears as you type.
// CommandBarProvider holds it (ShellLayout); CommandBarButton opens it from the sidebar.
// Uses: cmdk, react-query, api client and hooks, lib/commandItems, NewScanDialog, AddAppDialog,
// SendTestAlertButton (testResult), ShellContext, ui/dialog, ui/search (SearchTrigger).
// Used by: ShellLayout, Sidebar.
import { useQuery } from '@tanstack/react-query'
import { Command } from 'cmdk'
import {
  BookOpen,
  FileText,
  Globe,
  type LucideIcon,
  Plus,
  Radar,
  Search,
  Send,
  Settings,
  SquareArrowOutUpRight,
  TriangleAlert,
} from 'lucide-react'
import { createContext, type ReactNode, useContext, useEffect, useMemo, useState } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { toast } from 'sonner'
import { api, call } from '@/api/client'
import { useApps, useMe, useScans } from '@/api/hooks'
import { useSendTestAlert } from '@/api/hooks-alerts'
import type { Finding, Scan } from '@/api/types'
import { AddAppDialog } from '@/components/AddAppDialog'
import { NewScanDialog } from '@/components/NewScanDialog'
import { testResult } from '@/components/SendTestAlertButton'
import { useShell } from '@/components/ShellContext'
import { Dialog } from '@/components/ui/dialog'
import { SearchTrigger } from '@/components/ui/search'
import {
  type NavCommand,
  appCommands,
  appPageCommands,
  docCommands,
  mainCommands,
  monitoringCommands,
  settingsCommands,
} from '@/lib/commandItems'
import { useProject } from '@/lib/project'
import { reportKindLabel } from '@/lib/scanFilters'
import { useSidebarNarrow } from '@/lib/sidebar'
import { errorText } from '@/lib/utils'

const CommandBarContext = createContext<{ open: () => void }>({ open: () => {} })
export const useCommandBar = () => useContext(CommandBarContext)

/** True on a Mac, where the shortcut is Cmd+K. */
const isMac = () => typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform)
export const shortcutLabel = () => (isMac() ? '⌘K' : 'Ctrl K')

/** The issues to offer: the newest open ones, or the server's matches for what was typed. */
function useCommandIssues(term: string, enabled: boolean) {
  const { projectId } = useProject()
  return useQuery({
    enabled,
    queryKey: ['issues', 'command', term, { projectId }],
    queryFn: () =>
      call(
        api.GET('/api/issues', {
          params: {
            query: {
              q: term || undefined,
              status: term ? ['open', 'fixed', 'ignored', 'expected'] : ['open'],
              sort: 'newest',
              limit: term ? 8 : 5,
              project_id: projectId ?? undefined,
            },
          },
        }),
      ),
    placeholderData: (prev) => prev,
    staleTime: 10_000,
  })
}

function Row({
  icon: Icon,
  label,
  hint,
  value,
  onSelect,
}: {
  icon: LucideIcon
  label: string
  hint?: string
  value: string
  onSelect: () => void
}) {
  return (
    <Command.Item
      value={value}
      onSelect={onSelect}
      className="flex cursor-pointer items-center gap-2.5 rounded-md px-3 py-2 text-sm text-fg"
    >
      <Icon className="size-4 shrink-0 text-muted" aria-hidden />
      <span className="min-w-0 truncate">{label}</span>
      {hint && (
        <span className="ml-auto min-w-0 shrink truncate pl-3 text-xs text-muted">{hint}</span>
      )}
    </Command.Item>
  )
}

function reportCommand(s: Scan): NavCommand {
  const done = s.status === 'done'
  return {
    id: `scan:${s.id}`,
    label: `Report #${s.id}: ${s.app_name}`,
    hint: done ? reportKindLabel(s.kind) : s.status,
    value: `report scan ${s.id} ${s.app_name} ${s.kind} ${s.status}`,
    to: `/reports/${s.id}`,
  }
}

function issueCommand(f: Finding): NavCommand {
  return {
    id: `issue:${f.id}`,
    label: f.title,
    hint: [f.code, f.app_name].filter(Boolean).join(' · '),
    value: `${f.title} ${f.code ?? ''} ${f.app_name} ${f.location} issue`,
    to: `/issues/${f.id}`,
  }
}

function CommandList({
  onClose,
  onNewScan,
  onAddApp,
}: {
  onClose: () => void
  onNewScan: () => void
  onAddApp: () => void
}) {
  const navigate = useNavigate()
  const { appId } = useShell()
  const [search, setSearch] = useState('')
  const [term, setTerm] = useState('')
  const apps = useApps()
  const scans = useScans(undefined, 25) // the Reports page's own query, shared cache
  const admin = useMe().data?.is_admin === true
  const test = useSendTestAlert()

  // Ask the server once typing pauses.
  useEffect(() => {
    const t = window.setTimeout(() => setTerm(search.trim()), 200)
    return () => window.clearTimeout(t)
  }, [search])
  const issues = useCommandIssues(term, true)

  const typed = search.trim().length > 0
  const allApps = useMemo(() => apps.data ?? [], [apps.data])
  const current = allApps.find((a) => a.id === appId)
  const go = (to: string) => {
    onClose()
    navigate(to)
  }

  const appPages = typed
    ? allApps.flatMap(appPageCommands)
    : current
      ? appPageCommands(current)
      : []
  const groups: { heading: string; icon: LucideIcon; items: NavCommand[] }[] = [
    {
      heading: current && !typed ? current.name : 'App pages',
      icon: SquareArrowOutUpRight,
      items: appPages,
    },
    { heading: 'Apps', icon: Globe, items: appCommands(typed ? allApps : allApps.slice(0, 6)) },
    { heading: 'Pages', icon: SquareArrowOutUpRight, items: mainCommands() },
    {
      heading: typed ? 'Issues' : 'Newest issues',
      icon: TriangleAlert,
      items: (issues.data?.items ?? []).map(issueCommand),
    },
    {
      heading: 'Recent reports',
      icon: FileText,
      items: (scans.data ?? []).slice(0, typed ? 25 : 5).map(reportCommand),
    },
    {
      heading: 'Monitoring',
      icon: SquareArrowOutUpRight,
      items: typed ? monitoringCommands() : [],
    },
    { heading: 'Settings', icon: Settings, items: typed ? settingsCommands() : [] },
    { heading: 'Docs', icon: BookOpen, items: typed ? docCommands() : [] },
  ]

  function sendTest() {
    onClose()
    test.mutate(undefined, {
      onSuccess: (alert) => {
        toast.promise(testResult(alert.id), {
          loading: 'Test alert queued, waiting for delivery...',
          success: (text) => text,
          error: 'Could not read the delivery result',
        })
      },
      onError: (e) => toast.error(errorText(e)),
    })
  }

  return (
    <>
      <div className="flex items-center gap-2 border-b border-line px-4">
        <Search className="size-4 shrink-0 text-accent" aria-hidden />
        <Command.Input
          value={search}
          onValueChange={setSearch}
          placeholder="Jump to an app, issue, report or page, or run an action…"
          className="flex-1 bg-transparent py-3.5 text-sm text-fg outline-none placeholder:text-muted"
        />
        <kbd className="rounded border border-line px-1.5 font-mono text-[0.6875rem] text-muted">
          Esc
        </kbd>
      </div>
      <Command.List className="max-h-[min(60vh,460px)] overflow-y-auto p-2">
        <Command.Empty className="px-3 py-8 text-center text-sm text-muted">
          {issues.isFetching ? 'Searching…' : 'Nothing matches.'}
        </Command.Empty>
        <Command.Group heading="Actions">
          <Row
            icon={Radar}
            label="New report"
            hint={current ? current.name : undefined}
            value="new report scan start run check"
            onSelect={onNewScan}
          />
          <Row icon={Plus} label="Add app" value="add app new site website" onSelect={onAddApp} />
          {admin && (
            <Row
              icon={Send}
              label="Send test alert"
              value="send test alert notification"
              onSelect={sendTest}
            />
          )}
        </Command.Group>
        {groups
          .filter((g) => g.items.length > 0)
          .map((g) => (
            <Command.Group key={g.heading} heading={g.heading}>
              {g.items.map((c) => (
                <Row
                  key={c.id}
                  icon={g.icon}
                  label={c.label}
                  hint={c.hint}
                  value={`${c.id} ${c.value}`}
                  onSelect={() => go(c.to)}
                />
              ))}
            </Command.Group>
          ))}
      </Command.List>
    </>
  )
}

export function CommandBarProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const [newScan, setNewScan] = useState(false)
  const [addApp, setAddApp] = useState(false)
  // Each open starts fresh: a new key remounts the dialog's contents (empty search box).
  const [seq, setSeq] = useState(0)
  const { pathname } = useLocation()
  const { appId } = useShell()
  const inDocs = pathname === '/docs' || pathname.startsWith('/docs/')

  useEffect(() => {
    if (inDocs) return // the docs' own search answers Ctrl+K there
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setSeq((s) => s + 1)
        setOpen((o) => !o)
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [inDocs])

  const ctx = useMemo(
    () => ({
      open: () => {
        setSeq((s) => s + 1)
        setOpen(true)
      },
    }),
    [],
  )

  return (
    <CommandBarContext.Provider value={ctx}>
      {children}
      <Command.Dialog
        open={open}
        onOpenChange={setOpen}
        label="Command bar"
        overlayClassName="fixed inset-0 z-50 bg-overlay"
        contentClassName="surface fixed left-1/2 top-[14vh] z-50 w-[min(640px,92vw)] -translate-x-1/2 overflow-hidden rounded-xl border border-line shadow-2xl"
      >
        <CommandList
          key={seq}
          onClose={() => setOpen(false)}
          onNewScan={() => {
            setOpen(false)
            setNewScan(true)
          }}
          onAddApp={() => {
            setOpen(false)
            setAddApp(true)
          }}
        />
      </Command.Dialog>
      <Dialog open={newScan} onOpenChange={setNewScan}>
        {/* Kept rendered so Radix can play the closing animation; `seq` remounts it fresh. */}
        <NewScanDialog key={seq} appId={appId ?? undefined} onDone={() => setNewScan(false)} />
      </Dialog>
      {/* `seq` remounts it fresh, back at the choice between a website and a repo. */}
      <AddAppDialog key={seq} open={addApp} onOpenChange={setAddApp} />
    </CommandBarContext.Provider>
  )
}

/** The sidebar's search button: opens the command bar (the shortcut is shown next to it). */
export function CommandBarButton() {
  const { open } = useCommandBar()
  const narrow = useSidebarNarrow()
  const label = `Search and commands (${shortcutLabel()})`
  return (
    <SearchTrigger
      text="Search"
      shortcut={shortcutLabel()}
      onClick={open}
      iconOnly={narrow}
      aria-label={narrow ? label : undefined}
      title={narrow ? label : undefined}
      aria-haspopup="dialog"
    />
  )
}
