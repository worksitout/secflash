// Tests for DesktopGate: wide screens see the app, narrow ones see only "Desktop only".
// Uses: vitest, @testing-library/react, DesktopGate. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { DesktopGate } from './DesktopGate'

function setWidth(width: number, printing = false) {
  window.matchMedia = ((query: string) => {
    const min = Number(/min-width:\s*(\d+)px/.exec(query)?.[1] ?? 0)
    return {
      matches: (printing && query.includes('print')) || width >= min,
      media: query,
      addEventListener: () => {},
      removeEventListener: () => {},
    }
  }) as unknown as typeof window.matchMedia
}

describe('DesktopGate', () => {
  it('never gates printing, even on narrow paper', () => {
    setWidth(794, true)
    render(
      <DesktopGate>
        <p>the report</p>
      </DesktopGate>,
    )
    expect(screen.getByText('the report')).toBeInTheDocument()
  })

  it('shows the app at 1440px', () => {
    setWidth(1440)
    render(
      <DesktopGate>
        <p>the app</p>
      </DesktopGate>,
    )
    expect(screen.getByText('the app')).toBeInTheDocument()
    expect(screen.queryByText('Desktop only')).not.toBeInTheDocument()
  })

  it('shows only the Desktop only screen at 800px', () => {
    setWidth(800)
    render(
      <DesktopGate>
        <p>the app</p>
      </DesktopGate>,
    )
    expect(screen.getByText('Desktop only')).toBeInTheDocument()
    expect(screen.queryByText('the app')).not.toBeInTheDocument()
  })
})
