// ProjectColor: the six colours a project can have (tokens --project-* in styles/tokens.css),
// ProjectMark (the small square in a project's colour, beside its name) and ProjectColorPicker
// (six squares to pick one from, as radio buttons).
// Uses: api/hooks-projects (the Project type), lib/utils. Used by: ProjectSettingsPage, ProjectHeader,
// NewProjectDialog.
import type { Project } from '@/api/hooks-projects'
import { cn } from '@/lib/utils'

export type ProjectColor = NonNullable<Project['color']>

export const PROJECT_COLORS: { value: ProjectColor; label: string; fill: string }[] = [
  { value: 'blue', label: 'Blue', fill: 'bg-project-blue' },
  { value: 'orange', label: 'Orange', fill: 'bg-project-orange' },
  { value: 'green', label: 'Green', fill: 'bg-project-green' },
  { value: 'amber', label: 'Amber', fill: 'bg-project-amber' },
  { value: 'pink', label: 'Pink', fill: 'bg-project-pink' },
  { value: 'violet', label: 'Violet', fill: 'bg-project-violet' },
]

const fillOf = (color: string | undefined) =>
  (PROJECT_COLORS.find((c) => c.value === color) ?? PROJECT_COLORS[0]).fill

export function ProjectMark({ color, className }: { color?: string; className?: string }) {
  return (
    <span
      aria-hidden
      data-testid="project-mark"
      data-color={color}
      className={cn('inline-block size-3 shrink-0 rounded-sm', fillOf(color), className)}
    />
  )
}

export function ProjectColorPicker({
  name,
  value,
  onChange,
}: {
  /** The radio group's name: one per form on screen. */
  name: string
  value: ProjectColor
  onChange: (color: ProjectColor) => void
}) {
  return (
    <fieldset>
      <legend className="mb-1.5 block text-xs font-medium text-muted">Colour</legend>
      <div className="flex gap-2">
        {PROJECT_COLORS.map((c) => (
          <label key={c.value} title={c.label} className="cursor-pointer">
            <input
              type="radio"
              name={name}
              value={c.value}
              checked={c.value === value}
              onChange={() => onChange(c.value)}
              className="peer sr-only"
            />
            <span
              className={cn(
                'block size-7 rounded-sm outline-offset-2 peer-checked:outline-2 peer-checked:outline-fg peer-focus-visible:outline-2 peer-focus-visible:outline-focus',
                c.fill,
              )}
            />
            <span className="sr-only">{c.label}</span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}
