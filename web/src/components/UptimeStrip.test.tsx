// Tests for the uptime strip colouring (and its narrower gaps at 90 days), the uptime number
// formatting, and the uptime card's figures for the range picked.
// Uses: vitest, @testing-library/react, UptimeStrip, UptimeDaysCard, src/lib/uptime.
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import type { UptimeData } from '@/api/types'
import { dayPercent, dayStatus, formatUptime } from '@/lib/uptime'
import { rangeFigures } from './UptimeDaysCard'
import { UptimeStrip } from './UptimeStrip'

describe('dayStatus', () => {
  it('is ok with no downtime, partial for a short outage, down for a long one', () => {
    expect(dayStatus(0)).toBe('ok')
    expect(dayStatus(10)).toBe('partial')
    expect(dayStatus(71)).toBe('partial')
    expect(dayStatus(72)).toBe('down')
    expect(dayStatus(1440)).toBe('down')
  })
  it('turns minutes into a percentage of the day', () => {
    expect(dayPercent(0)).toBe(100)
    expect(dayPercent(720)).toBe(50)
    expect(dayPercent(5000)).toBe(0)
  })
})

describe('formatUptime', () => {
  it('shows a percentage, or No data yet when there is nothing', () => {
    expect(formatUptime(0.9987)).toBe('99.87%')
    expect(formatUptime(1)).toBe('100%')
    expect(formatUptime(null)).toBe('No data yet')
  })
})

describe('UptimeStrip', () => {
  it('draws one coloured bar per day with a tooltip', () => {
    render(
      <UptimeStrip
        days={[
          { date: '2026-10-01', down_minutes: 0 },
          { date: '2026-10-02', down_minutes: 30 },
          { date: '2026-10-03', down_minutes: 900 },
        ]}
      />,
    )
    const bars = screen.getAllByTestId('uptime-bar')
    expect(bars.map((b) => b.dataset.status)).toEqual(['ok', 'partial', 'down'])
    expect(bars[0]).toHaveClass('bg-ok')
    expect(bars[1]).toHaveClass('bg-medium')
    expect(bars[2]).toHaveClass('bg-critical')
    expect(bars[2].title).toContain('37.50%')
  })
  it('renders nothing without days', () => {
    const { container } = render(<UptimeStrip days={[]} />)
    expect(container).toBeEmptyDOMElement()
  })
  it('narrows the gaps past 30 days so 90 squares fit', () => {
    const days = (n: number) =>
      Array.from({ length: n }, (_, i) => ({
        date: `2026-0${1 + Math.floor(i / 28)}-${String(1 + (i % 28)).padStart(2, '0')}`,
        down_minutes: 0,
      }))
    const { unmount } = render(<UptimeStrip days={days(30)} />)
    expect(screen.getByRole('img')).toHaveClass('gap-[3px]')
    unmount()
    render(<UptimeStrip days={days(90)} />)
    expect(screen.getByRole('img')).toHaveClass('gap-px')
    expect(screen.getAllByTestId('uptime-bar')).toHaveLength(90)
  })
})

describe('rangeFigures', () => {
  const up: UptimeData = {
    available: true,
    response_time_ms: 210,
    uptime: { '24h': 1, '7d': 0.9995, '30d': 0.999 },
    period: { days: 7, uptime: 0.9995, response_time_ms: 184, response_days: 7 },
  }
  it("gives the range's uptime and average response time", () => {
    expect(rangeFigures(up, 7)).toBe('99.95% · response time 184 ms')
  })
  it('says when the response time covers less than the range (Gatus keeps 30 days)', () => {
    const long = {
      ...up,
      period: { days: 90, uptime: 0.998, response_time_ms: 190, response_days: 30 },
    }
    expect(rangeFigures(long as UptimeData, 90)).toBe(
      '99.80% · response time 190 ms (last 30 days)',
    )
  })
  it('falls back to the 30-day figure and the last check while another range loads', () => {
    expect(rangeFigures(up, 30)).toBe('99.90% · response time 210 ms')
    expect(rangeFigures({ ...up, period: undefined, response_time_ms: null }, 90)).toBe('')
  })
})
