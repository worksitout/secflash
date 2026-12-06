// Sidebar collapse state. Pinned (the default) keeps the sidebar open; unpinned shrinks it to an
// icon rail that opens over the page while hovered or focused. The pin choice is remembered.
// "narrow" is what the parts inside draw for: the rail, not the opened sidebar.
// Uses: react, localStorage. Used by: Sidebar (Frame), ProjectSwitcher, UserMenu.
import { createContext, useCallback, useContext, useState } from 'react'

const KEY = 'secflash.sidebar'

function readPinned(): boolean {
  try {
    return localStorage.getItem(KEY) !== 'collapsed'
  } catch {
    return true
  }
}

export function usePinned(): [boolean, (pinned: boolean) => void] {
  const [pinned, setState] = useState(readPinned)
  const set = useCallback((value: boolean) => {
    setState(value)
    try {
      localStorage.setItem(KEY, value ? 'pinned' : 'collapsed')
    } catch {
      // blocked storage: the choice lasts until reload
    }
  }, [])
  return [pinned, set]
}

export const SidebarNarrow = createContext(false)

export const useSidebarNarrow = () => useContext(SidebarNarrow)
