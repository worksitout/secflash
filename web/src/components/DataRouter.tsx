// DataRouter: a drop-in for <BrowserRouter> that is a react-router data router underneath, so pages
// can use useBlocker (App settings' unsaved-changes guard). It renders its children (the app's
// <Routes>) as the one catch-all route, so the route table stays plain JSX in App.tsx.
// A page that fails shows RouteError.
// Uses: react-router (createBrowserRouter, RouterProvider), RouteError. Used by: App.tsx.
import { createContext, useContext, useState } from 'react'
import { createBrowserRouter, RouterProvider } from 'react-router'
import { RouteError } from '@/components/RouteError'

const RoutesContext = createContext<React.ReactNode>(null)

/** '/' for the real app, '/demo' for the demo build (Vite's --base). */
const BASENAME = import.meta.env.BASE_URL.replace(/\/+$/, '') || '/'

function RouteTable() {
  return <>{useContext(RoutesContext)}</>
}

export function DataRouter({ children }: { children: React.ReactNode }) {
  const [router] = useState(() =>
    createBrowserRouter([{ path: '*', Component: RouteTable, ErrorBoundary: RouteError }], {
      basename: BASENAME,
    }),
  )
  return (
    <RoutesContext.Provider value={children}>
      <RouterProvider router={router} />
    </RoutesContext.Provider>
  )
}
