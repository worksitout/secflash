// The project picked in the sidebar switcher (null = all projects). Every list asks the API for
// this project only. Remembered in the browser, so a reload keeps it. ProjectScope wraps an area
// that picks the project with a control of its own (Monitoring's scope picker): inside it every
// data hook reads the project it is given, and setting one still sets the switcher's.
// Uses: react. Used by: ShellLayout (provider), MonitoringLayout and ScopeProvider (ProjectScope),
// ProjectSwitcher, the data hooks, AddAppForm.
import { createContext, useCallback, useContext, useMemo, useState } from 'react'

const KEY = 'secflash.project'

interface ProjectState {
  projectId: number | null
  setProjectId: (id: number | null) => void
}

const ProjectContext = createContext<ProjectState>({ projectId: null, setProjectId: () => {} })

function readStored(): number | null {
  try {
    const raw = localStorage.getItem(KEY)
    return raw ? Number(raw) || null : null
  } catch {
    return null
  }
}

export function ProjectProvider({ children }: { children: React.ReactNode }) {
  const [projectId, setState] = useState<number | null>(readStored)
  const setProjectId = useCallback((id: number | null) => {
    setState(id)
    try {
      if (id === null) localStorage.removeItem(KEY)
      else localStorage.setItem(KEY, String(id))
    } catch {
      // private window or blocked storage: the choice just isn't remembered
    }
  }, [])
  const value = useMemo(() => ({ projectId, setProjectId }), [projectId, setProjectId])
  return <ProjectContext.Provider value={value}>{children}</ProjectContext.Provider>
}

export function ProjectScope({
  projectId,
  children,
}: {
  projectId: number | null
  children: React.ReactNode
}) {
  const { setProjectId } = useContext(ProjectContext)
  const value = useMemo(() => ({ projectId, setProjectId }), [projectId, setProjectId])
  return <ProjectContext.Provider value={value}>{children}</ProjectContext.Provider>
}

export const useProject = () => useContext(ProjectContext)
