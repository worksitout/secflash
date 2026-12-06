// Tests for the Speed page picker in the New scan pop-up: every page ticked at first except legal
// ones (still listed), the run count, the note when more pages were found than the cap, and the
// loading and failed states.
// Uses: vitest, @testing-library/react, NewScanSpeedPages. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import type { SpeedPages } from '@/api/types'
import { defaultTicked, SpeedPagePicker } from './NewScanSpeedPages'

const APP = 'https://shop.example'

function data(paths: string[], total = paths.length): SpeedPages {
  return {
    pages: paths.map((p, i) => ({
      url: APP + p,
      label: i === 0 ? 'Home' : '',
      source: i === 0 ? 'saved' : 'sitemap',
      legal: /privacy|terms|impressum/.test(p),
    })),
    total,
    max: 20,
    out_of_scope: 0,
  }
}

function Picker({ d, devices = 2 }: { d: SpeedPages; devices?: number }) {
  const [ticked, setTicked] = useState(() => defaultTicked(d))
  return (
    <SpeedPagePicker
      appUrl={APP}
      data={d}
      loading={false}
      failed={false}
      ticked={ticked}
      setTicked={setTicked}
      devices={devices}
    />
  )
}

describe('Speed page picker', () => {
  it('ticks every page but the legal ones, which stay listed', () => {
    render(<Picker d={data(['/', '/pricing', '/privacy', '/terms-of-service', '/impressum'])} />)
    expect(screen.getByRole('checkbox', { name: '/' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: '/pricing' })).toBeChecked()
    for (const p of ['/privacy', '/terms-of-service', '/impressum']) {
      expect(screen.getByRole('checkbox', { name: p })).not.toBeChecked()
    }
    expect(screen.getAllByText('legal')).toHaveLength(3)
    expect(screen.getByText(/2 of 5 ticked, 12 PageSpeed runs, up to 10 at a time/)).toBeVisible()
    expect(screen.getByText(/Legal pages .* start unticked/)).toBeVisible()
  })

  it('a legal page can be ticked; the run count follows', async () => {
    const user = userEvent.setup()
    render(<Picker d={data(['/', '/privacy'])} devices={1} />)
    await user.click(screen.getByRole('checkbox', { name: '/privacy' }))
    expect(screen.getByRole('checkbox', { name: '/privacy' })).toBeChecked()
    expect(screen.getByText(/2 of 2 ticked, 6 PageSpeed runs/)).toBeVisible()
  })

  it('says when more pages were found than it shows', () => {
    const paths = ['/', ...Array.from({ length: 19 }, (_, i) => `/blog/${i}`)]
    render(<Picker d={data(paths, 57)} />)
    expect(screen.getAllByRole('checkbox')).toHaveLength(20)
    expect(screen.getByText(/Showing the first 20 of 57 pages found: 20 is the most/)).toBeVisible()
  })

  it('no cap note when everything fits', () => {
    render(<Picker d={data(['/', '/pricing'])} />)
    expect(screen.queryByText(/Showing the first/)).toBeNull()
  })

  it('shows loading and failed states', () => {
    const base = {
      appUrl: APP,
      data: undefined,
      ticked: [],
      setTicked: () => undefined,
      devices: 2,
    }
    const { rerender } = render(<SpeedPagePicker {...base} loading failed={false} />)
    expect(screen.getByText(/Looking for pages/)).toBeVisible()
    rerender(<SpeedPagePicker {...base} loading={false} failed />)
    expect(screen.getByText(/saved in App settings are tested, legal pages skipped/)).toBeVisible()
  })
})
