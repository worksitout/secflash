// ProjectHeader: what Home shows on top when a project is picked: the project's colour mark, name
// and description, and first among the actions a Pin button (Pinned when Home opens on this project
// after each sign-in, so it says why Home opened here; one click pins or unpins). No tab row: the
// sidebar is the one way to the Apps, Issues, Reports and Monitoring pages, which already show only
// the picked project. The project's settings are their own page (/project-settings).
// Uses: PageHeader, ProjectColor (ProjectMark), hooks-projects (Project, usePinProject), ui/button,
// sonner. Used by: HomePage.
import { Pin } from 'lucide-react'
import type { ReactNode } from 'react'
import { toast } from 'sonner'
import { type Project, usePinProject } from '@/api/hooks-projects'
import { PageHeader } from '@/components/PageHeader'
import { ProjectMark } from '@/components/ProjectColor'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/utils'

function PinButton({ project }: { project: Project }) {
  const pin = usePinProject()
  const pinned = project.pinned === true
  return (
    <Button
      variant="ghost"
      size="sm"
      aria-pressed={pinned}
      title="Home opens on this project after each sign-in"
      disabled={pin.isPending}
      className={pinned ? 'text-fg' : 'text-muted'}
      onClick={() =>
        pin.mutate(
          { id: project.id, pinned: !pinned },
          { onError: (err) => toast.error(errorText(err)) },
        )
      }
    >
      <Pin aria-hidden className={pinned ? 'fill-current' : undefined} />
      {pinned ? 'Pinned' : 'Pin'}
    </Button>
  )
}

export function ProjectHeader({ project, actions }: { project: Project; actions?: ReactNode }) {
  return (
    <div>
      <PageHeader
        crumbs={[{ label: project.name }]}
        title={
          <span className="flex min-w-0 items-center gap-3">
            <ProjectMark color={project.color} className="size-4" />
            <span className="truncate">{project.name}</span>
          </span>
        }
        subtitle={project.description || undefined}
        actions={
          <div className="flex items-center gap-2">
            <PinButton project={project} />
            {actions}
          </div>
        }
      />
    </div>
  )
}
