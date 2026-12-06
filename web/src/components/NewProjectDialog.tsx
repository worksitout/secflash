// NewProjectDialog: the pop-up that makes a project: its name, a description and one of the six
// colours. The caller holds the <Dialog> and gets the new project's id when it is made.
// Uses: hooks-projects (useCreateProject), ProjectColor, ui/dialog, ui/input, ui/button, sonner.
// Used by: ProjectSwitcher, ProjectSettingsPage.
import { useState } from 'react'
import { toast } from 'sonner'
import { useCreateProject } from '@/api/hooks-projects'
import { type ProjectColor, ProjectColorPicker } from '@/components/ProjectColor'
import { Button } from '@/components/ui/button'
import { DialogContent, DialogTitle } from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { errorText } from '@/lib/utils'

export function NewProjectDialog({ onDone }: { onDone: (id: number) => void }) {
  const create = useCreateProject()
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [color, setColor] = useState<ProjectColor>('blue')
  function submit(e: React.FormEvent) {
    e.preventDefault()
    create.mutate(
      { name: name.trim(), description: description.trim(), color },
      {
        onSuccess: (p) => {
          toast.success(`Project ${p.name} created`)
          onDone(p.id)
        },
        onError: (err) => toast.error(errorText(err)),
      },
    )
  }
  return (
    // No description line: the title says it (and this tells Radix none is meant).
    <DialogContent aria-describedby={undefined}>
      <DialogTitle>New project</DialogTitle>
      <form onSubmit={submit} className="mt-5 space-y-4">
        <div>
          <Label htmlFor="project-name" className="mb-1.5">
            Name
          </Label>
          <Input
            id="project-name"
            autoFocus
            required
            maxLength={120}
            placeholder="Acme Studio"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div>
          <Label htmlFor="project-description" className="mb-1.5">
            Description
          </Label>
          <Input
            id="project-description"
            maxLength={300}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>
        <ProjectColorPicker name="new-project-color" value={color} onChange={setColor} />
        <Button type="submit" disabled={create.isPending || !name.trim()}>
          Create project
        </Button>
      </form>
    </DialogContent>
  )
}
