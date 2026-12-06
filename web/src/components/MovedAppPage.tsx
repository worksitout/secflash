// MovedAppPage: an app page that moved (Privacy and scripts and Code into Security, RE exposure
// renamed Exposure, Scans renamed Reports). Old links land on the new page, at the section the old
// page was. The old link's own anchor is kept when the new page still has it (`keep`), or when the
// move names no section; the query string always comes along.
// RenamedScans: scans became reports, so an old /scans link (the list with its filters) lands on
// /reports and /scans/:id on that report, /reports/:id.
// Uses: react-router. Used by: src/App.tsx routes.
import { Navigate, useLocation, useParams } from 'react-router'

export function MovedAppPage({
  to,
  section,
  keep = [],
}: {
  to: string
  section?: string
  keep?: string[]
}) {
  const { id } = useParams()
  const { search, hash } = useLocation()
  const kept = hash !== '' && (!section || keep.includes(decodeURIComponent(hash.slice(1))))
  const anchor = kept ? hash : section ? `#${section}` : ''
  return <Navigate to={`/apps/${id}/${to}${search}${anchor}`} replace />
}

export function RenamedScans() {
  const { pathname, search, hash } = useLocation()
  return <Navigate to={pathname.replace(/^\/scans/, '/reports') + search + hash} replace />
}
