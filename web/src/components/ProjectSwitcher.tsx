// ProjectSwitcher: the top of the main sidebar. Picks the project every page shows (or All
// projects); under the list, Project settings opens /project-settings and New project makes one. A remembered project that was deleted falls back to All.
// On the collapsed sidebar rail it shows only its icon.
// Uses: hooks-projects, lib/project, lib/sidebar, NewProjectDialog, react-router,
// ui/dropdown-menu, ui/dialog.
// Used by: MainSidebar.
import { Check, ChevronsUpDown, FolderPlus, Layers, Settings } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { useProjects } from '@/api/hooks-projects'
import { NewProjectDialog } from '@/components/NewProjectDialog'
import { Dialog } from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useProject } from '@/lib/project'
import { useSidebarNarrow } from '@/lib/sidebar'
import { cn } from '@/lib/utils'

export function ProjectSwitcher() {
  const projects = useProjects()
  const { projectId, setProjectId } = useProject()
  const [creating, setCreating] = useState(false)
  const narrow = useSidebarNarrow()
  const list = projects.data ?? []
  const current = list.find((p) => p.id === projectId)

  useEffect(() => {
    if (projects.data && projectId !== null && !current) setProjectId(null)
  }, [projects.data, projectId, current, setProjectId])

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger
          aria-label="Switch project"
          title={narrow ? (current?.name ?? 'All projects') : undefined}
          className={cn(
            'flex h-9 w-full cursor-pointer items-center gap-2 rounded-md border border-field-line bg-field px-3 text-left text-sm hover:border-muted',
            narrow && 'justify-center px-0',
          )}
        >
          <Layers className="size-4 shrink-0 text-muted" aria-hidden />
          {!narrow && (
            <>
              <span className="truncate font-medium">{current?.name ?? 'All projects'}</span>
              <ChevronsUpDown className="ml-auto size-4 shrink-0 text-muted" aria-hidden />
            </>
          )}
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-56">
          <DropdownMenuItem current={projectId === null} onSelect={() => setProjectId(null)}>
            <Check className={projectId === null ? '' : 'invisible'} aria-hidden />
            All projects
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuLabel>Projects</DropdownMenuLabel>
          {list.map((p) => (
            <DropdownMenuItem
              key={p.id}
              current={p.id === projectId}
              onSelect={() => setProjectId(p.id)}
            >
              <Check className={p.id === projectId ? '' : 'invisible'} aria-hidden />
              <span className="truncate">{p.name}</span>
              <span className="ml-auto text-xs text-muted">{p.app_count}</span>
            </DropdownMenuItem>
          ))}
          <DropdownMenuSeparator />
          <DropdownMenuItem asChild>
            <Link to="/project-settings" className="text-fg no-underline">
              <Settings aria-hidden /> Project settings
            </Link>
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => setCreating(true)}>
            <FolderPlus aria-hidden /> New project
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <Dialog open={creating} onOpenChange={setCreating}>
        {creating && (
          <NewProjectDialog
            onDone={(id) => {
              setCreating(false)
              setProjectId(id)
            }}
          />
        )}
      </Dialog>
    </>
  )
}
