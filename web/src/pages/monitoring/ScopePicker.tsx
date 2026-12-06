// ScopePicker: the one control that says what every Monitoring page shows: All projects, one
// project, or one app inside a project (lib/monitorScope). It sits at the right end of the header
// strip on every Monitoring page, looks like the main sidebar's project switcher (the same icon
// and the same "All projects") and sets that switcher too. The list is every project with its
// apps under it, with a search box.
// Uses: lucide-react, ui/select, lib/monitorScope. Used by: MonitoringLayout.
import { AppWindow, Layers } from 'lucide-react'
import { Select, type SelectOption } from '@/components/ui/select'
import { NO_SCOPE, useMonitorScope } from '@/lib/monitorScope'

const projectValue = (id: number) => `p${id}`
const appValue = (id: number) => `a${id}`

export function ScopePicker() {
  const { projectId, appId, projects, apps, pick } = useMonitorScope()
  const options: SelectOption[] = [
    {
      value: '',
      label: 'All projects',
      icon: <Layers className="size-4 text-muted" aria-hidden />,
    },
    ...projects.flatMap((p) => [
      {
        value: projectValue(p.id),
        label: p.name,
        icon: <Layers className="size-4 text-muted" aria-hidden />,
      },
      ...apps
        .filter((a) => a.project_id === p.id)
        .map((a) => ({
          value: appValue(a.id),
          label: a.name,
          // Found by its project's name too. Set in under its project in the open list only.
          text: `${a.name} ${p.name}`,
          icon: <AppWindow className="size-4 text-muted [[role=option]_&]:ml-5" aria-hidden />,
        })),
    ]),
  ]
  const value = appId !== null ? appValue(appId) : projectId !== null ? projectValue(projectId) : ''

  function onPick(v: string) {
    if (!v) return pick(NO_SCOPE)
    const id = Number(v.slice(1))
    if (v.startsWith('p')) return pick({ projectId: id, appId: null })
    const app = apps.find((a) => a.id === id)
    if (app) pick({ projectId: app.project_id, appId: app.id })
  }

  return (
    <Select
      aria-label="Scope"
      className="w-60"
      // Until the lists are here a picked project or app has no name to show.
      placeholder="Loading"
      search
      searchPlaceholder="Search projects and apps"
      value={value}
      onValueChange={onPick}
      options={options}
    />
  )
}
