// Tests that Monitoring's charts really draw. jsdom has no layout, so ResponsiveContainer gets a
// fixed size here: the stacked bars keep their severity colours, only the top of a stack is rounded,
// lines and ranked bars render, and the table repeats the numbers.
// Uses: vitest, @testing-library/react, recharts, charts. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { type ReactElement, cloneElement } from 'react'
import type { ChartPoint } from '@/lib/monitorCharts'
import { RankedChart, SEVERITY_SERIES, TimeChart } from './charts'

vi.mock('recharts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('recharts')>()),
  ResponsiveContainer: ({ children }: { children: ReactElement<object> }) =>
    cloneElement(children, { width: 600, height: 220 } as object),
}))

const point = (label: string, critical: number, medium: number, info: number): ChartPoint => ({
  label,
  critical,
  medium,
  info,
})

describe('TimeChart', () => {
  const data = [point('1 Nov', 2, 1, 0), point('2 Nov', 0, 3, 1), point('3 Nov', 1, 0, 0)]

  it('draws stacked bars in the severity colours', () => {
    const { container } = render(
      <TimeChart title="Detections" data={data} series={SEVERITY_SERIES} noun="detections" />,
    )
    const fills = [...container.querySelectorAll('.recharts-bar-rectangle path')].map((p) =>
      p.getAttribute('fill'),
    )
    expect(fills.filter((f) => f === 'var(--critical)')).toHaveLength(2)
    expect(fills.filter((f) => f === 'var(--medium)')).toHaveLength(2)
    expect(fills.filter((f) => f === 'var(--info)')).toHaveLength(1)
  })

  it('rounds only the top of each stack', () => {
    const { container } = render(
      <TimeChart title="Detections" data={data} series={SEVERITY_SERIES} noun="detections" />,
    )
    const paths = [...container.querySelectorAll('.recharts-bar-rectangle path')]
    const rounded = paths.filter((p) => p.getAttribute('d')?.includes('A'))
    expect(rounded).toHaveLength(data.length)
  })

  it('draws lines', () => {
    const { container } = render(
      <TimeChart title="Lines" data={data} series={SEVERITY_SERIES} kind="lines" noun="things" />,
    )
    expect(container.querySelectorAll('.recharts-line-curve')).toHaveLength(3)
  })

  it('has a legend with two or more series, and none with one', () => {
    const { rerender } = render(
      <TimeChart title="Two" data={data} series={SEVERITY_SERIES} noun="things" />,
    )
    expect(screen.getAllByText('Critical').length).toBeGreaterThan(1)
    rerender(<TimeChart title="One" data={data} series={[SEVERITY_SERIES[1]]} noun="things" />)
    expect(screen.getAllByText('Medium')).toHaveLength(1)
  })

  it('repeats the numbers in a table', () => {
    render(<TimeChart title="Two" data={data} series={SEVERITY_SERIES} noun="things" />)
    const row = screen.getByRole('rowheader', { name: '2 Nov', hidden: true }).closest('tr')
    expect(row).toHaveTextContent('2 Nov031')
  })

  it('says so with nothing to plot, and draws no chart', () => {
    const { container } = render(
      <TimeChart
        title="Empty"
        data={[point('1 Nov', 0, 0, 0)]}
        series={SEVERITY_SERIES}
        noun="detections"
      />,
    )
    expect(screen.getByText('No detections in this range yet.')).toBeInTheDocument()
    expect(container.querySelector('.recharts-surface')).toBeNull()
  })

  it('turns one point into a sentence', () => {
    const { container } = render(
      <TimeChart
        title="One"
        data={[point('1 Nov', 0, 0, 0), point('2 Nov', 2, 1, 0)]}
        series={SEVERITY_SERIES}
        noun="detections"
      />,
    )
    expect(screen.getByText('3 detections in this range, all on 2 Nov.')).toBeInTheDocument()
    expect(container.querySelector('.recharts-surface')).toBeNull()
  })

  it('keeps one of something in the singular', () => {
    render(
      <TimeChart
        title="One"
        data={[point('2 Nov', 1, 0, 0)]}
        series={SEVERITY_SERIES}
        noun="changes"
      />,
    )
    expect(screen.getByText('1 change in this range, on 2 Nov.')).toBeInTheDocument()
  })

  it('leaves out the place when the point has no label', () => {
    render(
      <TimeChart title="One" data={[point('', 2, 0, 0)]} series={SEVERITY_SERIES} noun="issues" />,
    )
    expect(screen.getByText('2 issues in this range.')).toBeInTheDocument()
  })
})

describe('RankedChart', () => {
  it('draws a bar for each entry', () => {
    const { container } = render(
      <RankedChart
        title="Per repo"
        label="Issues"
        fallback="Nothing"
        data={[
          { label: 'me/shop', value: 5 },
          { label: 'me/blog', value: 3 },
        ]}
      />,
    )
    expect(container.querySelectorAll('.recharts-bar-rectangle')).toHaveLength(2)
  })

  it('uses the fallback for one bar: that is just a number', () => {
    const { container } = render(
      <RankedChart
        title="Per repo"
        label="Issues"
        fallback="me/shop added 5 issues."
        data={[{ label: 'me/shop', value: 5 }]}
      />,
    )
    expect(screen.getByText('me/shop added 5 issues.')).toBeInTheDocument()
    expect(container.querySelector('.recharts-surface')).toBeNull()
  })
})
