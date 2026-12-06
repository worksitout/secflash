// Tests for Monitoring's Overview from real data, never reading as all clear for what isn't running
// or connected, and Detections saying the host watch isn't running.
// Uses: vitest, @testing-library/react, monitoringTestSetup. Used by: `pnpm test`.
import { data, open, rowList, row, resetMonitoringData } from './monitoringTestSetup'
import { fireEvent, screen, within } from '@testing-library/react'

beforeEach(resetMonitoringData)

describe('Overview', () => {
  it('says where things stand, from real data', () => {
    open('/monitoring/overview')
    const lines = rowList('Where things stand')
    expect(
      within(lines).getByRole('link', { name: /Threats.*2 packages to update/ }),
    ).toHaveAttribute('href', '/monitoring/threats')
    expect(within(lines).getByText('3 critical, 4 medium')).toBeInTheDocument()
    expect(within(lines).getByText('1 of 2 down')).toBeInTheDocument()
    expect(within(lines).getByText('No reading yet')).toBeInTheDocument()
  })

  it('never reads as all clear for what is not running or connected', () => {
    open('/monitoring/overview')
    const lines = rowList('Where things stand')
    expect(
      within(lines).getByRole('link', { name: /Hosting accounts.*None connected/ }),
    ).toHaveAttribute('href', '/monitoring/overview?tab=setup')
    expect(
      within(lines).getByRole('link', { name: /Attack detection.*Not set up/ }),
    ).toHaveAttribute('href', '/monitoring/overview?tab=setup')
  })

  it('lists new critical and medium issues, not fixed or info ones', () => {
    data.feed = [
      row({ id: 1, title: 'A new one' }),
      row({ id: 2, title: 'A fixed one', change: 'fixed', status: 'fixed' }),
      row({ id: 3, title: 'A small one', severity: 'info' }),
    ]
    open('/monitoring/overview')
    const list = rowList('New in the last 7 days')
    fireEvent.click(within(list).getByRole('button', { name: /A new one/ }))
    expect(
      within(screen.getByRole('dialog')).getByRole('link', { name: /Open issue page/ }),
    ).toHaveAttribute('href', '/issues/11')
    expect(within(list).queryByText('A fixed one')).toBeNull()
    expect(within(list).queryByText('A small one')).toBeNull()
  })

  it('leaves out what appeared and has been fixed since', () => {
    data.feed = [
      row({ id: 1, title: 'Still open' }),
      row({ id: 2, title: 'Added and later fixed', status: 'fixed' }),
    ]
    open('/monitoring/overview')
    const list = rowList('New in the last 7 days')
    expect(within(list).getByText('Still open')).toBeInTheDocument()
    expect(within(list).queryByText('Added and later fixed')).toBeNull()
  })
})

describe('Detections', () => {
  it("says the host watch isn't running, so empty can't be read as safe", () => {
    open('/monitoring/detections')
    expect(screen.getByText('Host watch isn’t running')).toBeInTheDocument()
    expect(screen.getByText(/doesn’t mean nothing happened/)).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Detections' })).toBeNull()
  })

  it('lists what is not watched yet', () => {
    open('/monitoring/detections')
    const list = rowList('Not watched yet')
    expect(within(list).getByText('Startup scripts')).toBeInTheDocument()
    expect(within(list).queryByText('Accounts and access')).toBeNull()
  })
})
