// OpenOnPinned: the dashboard opens on the project the signed-in person pinned. Once per browser
// session (a tab, until it is closed), when the project list arrives, the pinned project becomes
// the picked one; after that the switcher is free and a reload keeps what was picked. Nobody
// pinned anything: the remembered project stays, as before. Renders nothing.
// Uses: hooks-projects (useProjects), lib/project. Used by: ShellLayout.
import { useEffect } from 'react'
import { useProjects } from '@/api/hooks-projects'
import { useProject } from '@/lib/project'

const KEY = 'secflash.project.opened'

function alreadyOpened(): boolean {
  try {
    return sessionStorage.getItem(KEY) === '1'
  } catch {
    return false
  }
}

export function OpenOnPinned() {
  const projects = useProjects().data
  const { setProjectId } = useProject()
  useEffect(() => {
    if (!projects || alreadyOpened()) return
    try {
      sessionStorage.setItem(KEY, '1')
    } catch {
      // private window or blocked storage: it opens on the pinned project on every load
    }
    const pinned = projects.find((p) => p.pinned)
    if (pinned) setProjectId(pinned.id)
  }, [projects, setProjectId])
  return null
}
