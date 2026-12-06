// Tests for ColumnMap in the DOM: headers and boxes render with their words, hover and keyboard
// focus trace a path, a filter dims the rest, Enter selects, a box with details opens in place,
// line styles reach the SVG, and the legend names dots and lines.
// Uses: vitest, testing-library, components/maps. Used by: pnpm test.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { ColumnMap } from './ColumnMap'
import { MapLegend } from './MapLegend'
import type { MapColumn, MapEdge, MapNode } from './types'

const COLUMNS: MapColumn[] = [
  { id: 'from', title: 'Comes from', align: 'top' },
  { id: 'via', title: 'Goes through' },
  { id: 'to', title: 'Ends at' },
]
const NODES: MapNode[] = [
  { id: 'root', column: 'from', title: 'root.example', mono: true, tone: 'ok', toneLabel: 'Fine' },
  { id: 'one', column: 'via', title: 'one', subtitle: 'answers', tone: 'ok' },
  { id: 'two', column: 'via', title: 'two', subtitle: 'open to everyone', tone: 'warning' },
  { id: 'gap', column: 'via', title: 'Nothing here', variant: 'slot', selectable: false },
  {
    id: 'server',
    column: 'to',
    title: 'Server',
    note: '3',
    tone: 'critical',
    details: [
      { id: 'web', title: 'web', note: '443' },
      {
        id: 'db',
        title: 'db',
        note: '5432',
        tone: 'critical',
        toneLabel: 'Open',
        selectable: true,
      },
    ],
  },
  { id: 'other', column: 'to', title: 'Other place' },
]
const EDGES: MapEdge[] = [
  { id: 'e1', from: 'root', to: 'one' },
  { id: 'e2', from: 'root', to: 'two' },
  { id: 'e3', from: 'one', to: 'other', style: 'dashed' },
  { id: 'e4', from: 'two', to: 'server', style: 'thick', tone: 'warning' },
  { id: 'e5', from: 'gap', to: 'server', style: 'dashdot', tone: 'critical' },
]

const box = (id: string) => document.querySelector(`[data-map-node="${id}"]`) as HTMLElement
const line = (id: string) => document.querySelector(`[data-map-edge="${id}"]`) as SVGPathElement
const dimmed = (el: Element) => el.hasAttribute('data-dimmed')

function show(props: Partial<Parameters<typeof ColumnMap>[0]> = {}) {
  return render(
    <ColumnMap label="Test map" columns={COLUMNS} nodes={NODES} edges={EDGES} {...props} />,
  )
}

describe('ColumnMap', () => {
  it('shows the column headers and every box with its words', () => {
    show()
    const map = screen.getByRole('group', { name: 'Test map' })
    for (const title of ['Comes from', 'Goes through', 'Ends at']) {
      expect(within(map).getByText(title)).toBeInTheDocument()
    }
    expect(within(map).getAllByRole('button')).toHaveLength(NODES.length)
    expect(screen.getByRole('button', { name: /^two, open to everyone/ })).toBeInTheDocument()
    // Where a box leads and what its dot means are said, not only drawn.
    expect(
      screen.getByRole('button', { name: /^Fine, root\.example, Leads to one, two$/ }),
    ).toBeInTheDocument()
    expect(box('root').style.left).toBe('0%')
    expect(box('one').style.top).not.toBe(box('two').style.top)
  })

  it('draws one line per edge with its style and tone', () => {
    show()
    expect(document.querySelectorAll('[data-map-edge]')).toHaveLength(EDGES.length)
    expect(line('e1').getAttribute('stroke-dasharray')).toBeNull()
    expect(line('e3').getAttribute('stroke-dasharray')).toBe('5 5')
    expect(line('e4').getAttribute('stroke-width')).toBe('3')
    expect(line('e4').getAttribute('class')).toContain('stroke-medium')
    expect(line('e5').getAttribute('stroke-dasharray')).toBe('10 4 2 4')
    expect(line('e5').getAttribute('class')).toContain('stroke-critical')
    expect(line('e1').getAttribute('vector-effect')).toBe('non-scaling-stroke')
  })

  it('traces a path on hover and lets go when the pointer leaves', async () => {
    const user = userEvent.setup()
    show()
    await user.hover(screen.getByRole('button', { name: /^two, open to everyone/ }))
    expect(dimmed(box('root'))).toBe(false)
    expect(dimmed(box('two'))).toBe(false)
    expect(dimmed(box('server'))).toBe(false)
    expect(dimmed(box('one'))).toBe(true)
    expect(dimmed(box('other'))).toBe(true)
    expect(dimmed(line('e4'))).toBe(false)
    expect(dimmed(line('e1'))).toBe(true)
    await user.unhover(screen.getByRole('button', { name: /^two, open to everyone/ }))
    expect(document.querySelectorAll('[data-dimmed]')).toHaveLength(0)
  })

  it('traces with the keyboard and selects with Enter', async () => {
    const onSelect = vi.fn()
    const user = userEvent.setup()
    show({ onSelect })
    await user.tab()
    expect(screen.getByRole('button', { name: /root\.example/ })).toHaveFocus()
    await user.tab()
    expect(screen.getByRole('button', { name: /^one, answers/ })).toHaveFocus()
    expect(dimmed(box('two'))).toBe(true)
    await user.keyboard('{Enter}')
    expect(onSelect).toHaveBeenCalledWith('one')
  })

  it('does nothing on a click when the box is not selectable', async () => {
    const onSelect = vi.fn()
    const user = userEvent.setup()
    show({ onSelect })
    const gap = screen.getByRole('button', { name: /Nothing here/ })
    expect(gap).toHaveAttribute('aria-disabled', 'true')
    await user.click(gap)
    expect(onSelect).not.toHaveBeenCalled()
  })

  it('dims what a filter leaves out, and a hover overrides it', async () => {
    const user = userEvent.setup()
    show({ filter: { nodes: new Set(['root', 'two', 'server']) } })
    expect(dimmed(box('one'))).toBe(true)
    expect(dimmed(box('two'))).toBe(false)
    expect(dimmed(line('e4'))).toBe(false)
    expect(dimmed(line('e1'))).toBe(true)
    expect(dimmed(line('e5'))).toBe(true)
    await user.hover(screen.getByRole('button', { name: /^one, answers/ }))
    expect(dimmed(box('one'))).toBe(false)
    expect(dimmed(box('two'))).toBe(true)
  })

  it('keeps only the lines a filter names', () => {
    show({ filter: { nodes: new Set(['root', 'two', 'server']), edges: new Set(['e2']) } })
    expect(dimmed(line('e2'))).toBe(false)
    expect(dimmed(line('e4'))).toBe(true)
  })

  it('opens a box with details in place, one level, and selects a row', async () => {
    const onSelect = vi.fn()
    const user = userEvent.setup()
    show({ onSelect })
    const head = screen.getByRole('button', { name: /^Server/ })
    expect(head).toHaveAttribute('aria-expanded', 'false')
    const before = box('server').style.height
    await user.click(head)
    expect(head).toHaveAttribute('aria-expanded', 'true')
    expect(onSelect).not.toHaveBeenCalled()
    const inside = screen.getByRole('list', { name: 'Inside Server' })
    expect(within(inside).getAllByRole('listitem')).toHaveLength(2)
    expect(within(inside).getByText('5432')).toBeInTheDocument()
    expect(parseInt(box('server').style.height)).toBeGreaterThan(parseInt(before))
    // Only the row marked selectable is a button.
    expect(within(inside).getAllByRole('button')).toHaveLength(1)
    await user.click(within(inside).getByRole('button', { name: /db/ }))
    expect(onSelect).toHaveBeenCalledWith('db')
    await user.click(head)
    expect(screen.queryByRole('list', { name: 'Inside Server' })).not.toBeInTheDocument()
  })

  it('scrolls inside itself past maxHeight and renders 200 boxes', () => {
    const nodes: MapNode[] = Array.from({ length: 200 }, (_, i) => ({
      id: `n${i}`,
      column: 'via',
      title: `name-${i}`,
    }))
    show({ nodes, edges: [], maxHeight: 640 })
    const map = screen.getByRole('group', { name: 'Test map' })
    expect(map.style.maxHeight).toBe('640px')
    expect(map.className).toContain('overflow-y-auto')
    expect(within(map).getAllByRole('button')).toHaveLength(200)
  })
})

describe('MapLegend', () => {
  it('names dots and lines', () => {
    render(
      <MapLegend
        items={[
          { label: 'Fix now', tone: 'critical' },
          { label: 'Not seen', line: 'dashed' },
        ]}
      />,
    )
    const legend = screen.getByRole('list', { name: 'Legend' })
    expect(within(legend).getByText('Fix now')).toBeInTheDocument()
    expect(legend.querySelector('path')?.getAttribute('stroke-dasharray')).toBe('5 5')
  })
})
