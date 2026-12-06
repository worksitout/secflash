// ProjectSettingsPage (/project-settings): one project's settings. A project select on top (it
// switches the picked project for the whole app; with All projects picked the page starts on the
// pinned project, else the first), then name, description and colour saved together, Pin or
// Unpin (the project this person's dashboard opens on) and Delete (admins only, never the last
// project): one confirm first, then a move to Trash with Undo, after which another project is picked. New project sits
// in the header.
// Uses: hooks-projects, lib/project, ConfirmDialog, rowActions (useDeleteWithUndo), AdminOnly (useIsAdmin),
// NewProjectDialog, ProjectColor, PageHeader, QueryError, ui/*, sonner.
// Used by: src/App.tsx routes; opened from ProjectSwitcher and the command bar.
import { Pin, PinOff } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { type Project, usePinProject, useProjects, useUpdateProject } from '@/api/hooks-projects'
import { useIsAdmin } from '@/components/AdminOnly'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { NewProjectDialog } from '@/components/NewProjectDialog'
import { PageHeader } from '@/components/PageHeader'
import { type ProjectColor, ProjectColorPicker, ProjectMark } from '@/components/ProjectColor'
import { QueryError, queryFailed } from '@/components/QueryError'
import { useDeleteWithUndo } from '@/components/rowActions'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { useProject } from '@/lib/project'
import { errorText } from '@/lib/utils'

export default function ProjectSettingsPage() {
  const projects = useProjects()
  const { projectId, setProjectId } = useProject()
  const [creating, setCreating] = useState(false)
  const list = projects.data ?? []
  const shown = list.find((p) => p.id === projectId) ?? list.find((p) => p.pinned) ?? list[0]
  // Where the app goes when the shown project is deleted: the pinned one, else the first left.
  const others = list.filter((p) => p.id !== shown?.id)
  const next = others.find((p) => p.pinned) ?? others[0]

  return (
    <div className="max-w-2xl">
      <PageHeader
        title="Project settings"
        actions={<Button onClick={() => setCreating(true)}>New project</Button>}
      />
      {projects.isLoading && <ListSkeleton rows={3} />}
      {queryFailed(projects) && <QueryError query={projects} what="the projects" />}
      {shown && (
        <div className="space-y-6">
          <div>
            <Label htmlFor="project-settings-project" className="mb-1.5">
              Project
            </Label>
            <Select
              id="project-settings-project"
              value={shown.id}
              onValueChange={(v) => setProjectId(Number(v))}
              options={list.map((p) => ({
                value: p.id,
                label: p.name,
                icon: <ProjectMark color={p.color} />,
              }))}
            />
          </div>
          {/* Keyed: another project starts from that project's values. */}
          <ProjectForm
            key={shown.id}
            project={shown}
            canDelete={next !== undefined}
            onDeleted={() => setProjectId(next?.id ?? null)}
          />
        </div>
      )}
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
    </div>
  )
}

function ProjectForm({
  project,
  canDelete,
  onDeleted,
}: {
  project: Project
  /** False for the last project: it always stays. */
  canDelete: boolean
  onDeleted: () => void
}) {
  const admin = useIsAdmin()
  const update = useUpdateProject()
  const pin = usePinProject()
  const del = useDeleteWithUndo('project', project.id, project.name, onDeleted)
  const [confirming, setConfirming] = useState(false)
  const [name, setName] = useState(project.name)
  const [description, setDescription] = useState(project.description ?? '')
  const [color, setColor] = useState<ProjectColor>(project.color ?? 'blue')
  const pinned = project.pinned === true
  const changed =
    name.trim() !== project.name ||
    description.trim() !== (project.description ?? '') ||
    color !== (project.color ?? 'blue')

  function save(e: React.FormEvent) {
    e.preventDefault()
    update.mutate(
      { id: project.id, name: name.trim(), description: description.trim(), color },
      {
        onSuccess: () => toast.success('Project saved'),
        onError: (err) => toast.error(errorText(err)),
      },
    )
  }

  return (
    <Card className="divide-y divide-line">
      <form onSubmit={save} className="space-y-4 px-6 py-5">
        <div>
          <Label htmlFor="project-settings-name" className="mb-1.5">
            Name
          </Label>
          <Input
            id="project-settings-name"
            required
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div>
          <Label htmlFor="project-settings-description" className="mb-1.5">
            Description
          </Label>
          <Input
            id="project-settings-description"
            maxLength={300}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>
        <ProjectColorPicker name="project-settings-color" value={color} onChange={setColor} />
        <Button type="submit" disabled={update.isPending || !changed || !name.trim()}>
          Save
        </Button>
      </form>
      <div className="flex items-center justify-between gap-4 px-6 py-5 text-sm">
        <span>Open the dashboard here</span>
        <Button
          variant="secondary"
          disabled={pin.isPending}
          onClick={() =>
            pin.mutate(
              { id: project.id, pinned: !pinned },
              { onError: (err) => toast.error(errorText(err)) },
            )
          }
        >
          {pinned ? <PinOff aria-hidden /> : <Pin aria-hidden />}
          {pinned ? 'Unpin' : 'Pin'}
        </Button>
      </div>
      {admin && canDelete && (
        <div className="px-6 py-5">
          <Button variant="destructive" onClick={() => setConfirming(true)}>
            Delete
          </Button>
          <ConfirmDialog
            open={confirming}
            onOpenChange={setConfirming}
            title={`Delete ${project.name}?`}
            description="Its apps move to Trash with it."
            confirm="Delete"
            onConfirm={() => {
              setConfirming(false)
              del()
            }}
          />
        </div>
      )}
    </Card>
  )
}
