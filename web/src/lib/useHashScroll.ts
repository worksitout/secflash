// Scrolls to the section named in the URL hash (/apps/3/uptime#certificate) once the page has
// loaded the data that renders it. React Router doesn't do this for client-side navigation.
// Uses: react-router. Used by: app pages linked to by section (Security, Uptime, App settings).
import { useEffect } from 'react'
import { useLocation } from 'react-router'

export function useHashScroll(ready: boolean) {
  const { hash } = useLocation()
  useEffect(() => {
    if (!ready || !hash) return
    const el = document.getElementById(decodeURIComponent(hash.slice(1)))
    el?.scrollIntoView?.({ block: 'start' })
  }, [ready, hash])
}
