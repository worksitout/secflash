// Tests for DataRouter: the plain <Routes> table inside it renders and navigates like under
// BrowserRouter, and pages inside it may use useBlocker (which needs a data router).
// Uses: vitest, @testing-library/react, react-router, DataRouter. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Link, Route, Routes, useBlocker } from 'react-router'
import { DataRouter } from './DataRouter'

function Guarded() {
  const blocker = useBlocker(false)
  return (
    <>
      <p>Settings {blocker.state}</p>
      <Link to="/apps/7">App seven</Link>
    </>
  )
}

it('renders the route table, navigates and allows useBlocker', async () => {
  window.history.pushState({}, '', '/settings')
  render(
    <DataRouter>
      <Routes>
        <Route path="/settings" element={<Guarded />} />
        <Route path="/apps/:id" element={<p>App page</p>} />
      </Routes>
    </DataRouter>,
  )
  expect(screen.getByText('Settings unblocked')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('link', { name: 'App seven' }))
  expect(await screen.findByText('App page')).toBeInTheDocument()
  expect(window.location.pathname).toBe('/apps/7')
  window.history.pushState({}, '', '/')
})

function Crash(): never {
  throw new Error('boom in page')
}

it('shows the error screen with the message when a page crashes', () => {
  const quiet = vi.spyOn(console, 'error').mockImplementation(() => {})
  window.history.pushState({}, '', '/crash')
  render(
    <DataRouter>
      <Routes>
        <Route path="/crash" element={<Crash />} />
      </Routes>
    </DataRouter>,
  )
  expect(screen.getByRole('heading', { name: 'This page hit an error' })).toBeInTheDocument()
  expect(screen.getByText('boom in page')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Go to Home' })).toBeInTheDocument()
  quiet.mockRestore()
  window.history.pushState({}, '', '/')
})
