// Tests for Monitoring's first-visit setup wizard and the Setup steps tab of Overview.
// Uses: vitest, @testing-library/react, monitoringTestSetup. Used by: `pnpm test`.
import {
  data,
  finish,
  open,
  where,
  rowList,
  steps,
  resetMonitoringData,
} from './monitoringTestSetup'
import { fireEvent, screen, within } from '@testing-library/react'

beforeEach(resetMonitoringData)

describe('setup wizard', () => {
  const wizard = () => within(screen.getByRole('dialog'))

  it('opens on an admin first visit, one step at a time', () => {
    data.setup = steps(false)
    open('/monitoring/overview')
    expect(wizard().getByRole('heading', { name: 'Choose what to watch' })).toBeInTheDocument()
    expect(wizard().getByText(/step 1 of 2/)).toBeInTheDocument()
    expect(wizard().getByText('2 apps')).toBeInTheDocument()
    fireEvent.click(wizard().getByRole('button', { name: 'Next' }))
    expect(wizard().getByRole('heading', { name: 'Choose where alerts go' })).toBeInTheDocument()
    expect(wizard().getByText('No channel connected')).toBeInTheDocument()
    fireEvent.click(wizard().getByRole('button', { name: 'Back' }))
    expect(wizard().getByText(/step 1 of 2/)).toBeInTheDocument()
  })

  it('stays closed once finished, and for a member', () => {
    open('/monitoring/overview')
    expect(screen.queryByRole('dialog')).toBeNull()
    data.setup = steps(false)
    open('/monitoring/overview', false)
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('marks it finished on Finish and on Skip', () => {
    data.setup = steps(false)
    open('/monitoring/overview')
    fireEvent.click(wizard().getByRole('button', { name: 'Skip for now' }))
    expect(finish).toHaveBeenLastCalledWith(true, expect.anything())
    fireEvent.click(wizard().getByRole('button', { name: 'Next' }))
    fireEvent.click(wizard().getByRole('button', { name: 'Finish' }))
    expect(finish).toHaveBeenCalledTimes(2)
  })

  it('links to the real place and has no field to type in', () => {
    data.setup = steps(false)
    open('/monitoring/overview')
    fireEvent.click(wizard().getByRole('button', { name: 'Next' }))
    expect(wizard().queryByRole('textbox')).toBeNull()
    fireEvent.click(wizard().getByRole('link', { name: 'Open Alert channels' }))
    expect(where()).toBe('/monitoring/overview?integrations')
    expect(screen.queryByRole('dialog')).toBeNull()
  })
})

describe('Setup steps', () => {
  it('is a place of Overview, under it in the sidebar while Overview is open', () => {
    open('/monitoring/threats')
    const nav = within(screen.getByRole('navigation', { name: 'Monitoring' }))
    expect(nav.queryByRole('link', { name: 'Setup steps' })).toBeNull()
    fireEvent.click(nav.getByRole('link', { name: 'Overview' }))
    const places = within(nav.getByRole('list', { name: 'Overview' }))
    expect(places.getAllByRole('link').map((l) => l.textContent)).toEqual(['Status', 'Setup steps'])
    expect(places.getByRole('link', { name: 'Status' })).toHaveAttribute('aria-current', 'page')
    expect(screen.queryByRole('tab')).toBeNull()
    expect(rowList('Where things stand')).toBeInTheDocument()
    fireEvent.click(places.getByRole('link', { name: 'Setup steps' }))
    expect(where()).toBe('/monitoring/overview?tab=setup')
    expect(screen.getByText('1 of 2 steps done')).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Where things stand' })).toBeNull()
  })

  it('still answers at /monitoring/setup, keeping the filters', () => {
    open('/monitoring/setup?severity=critical')
    expect(where()).toBe('/monitoring/overview?severity=critical&tab=setup')
    const nav = within(screen.getByRole('navigation', { name: 'Monitoring' }))
    expect(nav.getByRole('link', { name: 'Setup steps' })).toHaveAttribute('aria-current', 'page')
    // The places carry the filters too.
    expect(nav.getByRole('link', { name: 'Status' })).toHaveAttribute(
      'href',
      '/monitoring/overview?severity=critical',
    )
  })

  it('shows every step with its real status after the wizard is done', () => {
    open('/monitoring/setup')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByText('1 of 2 steps done')).toBeInTheDocument()
    const alerts = within(screen.getByRole('region', { name: 'Choose where alerts go' }))
    expect(alerts.getByText('Not done yet')).toBeInTheDocument()
    expect(alerts.getByText('No channel connected')).toBeInTheDocument()
    expect(alerts.getByRole('link', { name: 'Open Alert channels' })).toBeInTheDocument()
  })

  it('runs the wizard again', () => {
    open('/monitoring/setup')
    fireEvent.click(screen.getByRole('button', { name: 'Run the wizard again' }))
    expect(within(screen.getByRole('dialog')).getByText(/step 1 of 2/)).toBeInTheDocument()
  })

  it('is read-only for a member', () => {
    open('/monitoring/setup', false)
    expect(screen.queryByRole('button', { name: 'Run the wizard again' })).toBeNull()
    expect(screen.getByText(/Only an admin can change these/)).toBeInTheDocument()
    expect(screen.getByText('An admin has to do this')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Open Alert channels' })).toBeNull()
  })
})
