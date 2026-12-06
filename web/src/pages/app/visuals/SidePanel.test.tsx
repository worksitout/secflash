// Tests for the side panel's layout rules (jsdom has no layout, so the structure and styles that
// guarantee them): the open card's height comes from the drawing, the head stays, the list scrolls.
// Uses: SidePanel, FixList, vitest, testing-library. Used by: vitest.
import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { FixList } from './FixList'
import { PANEL_MIN_HEIGHT, SidePanel, WithPanel } from './SidePanel'

afterEach(() => vi.restoreAllMocks())

function open() {
  return render(
    <WithPanel
      onClose={() => {}}
      panel={
        <SidePanel title="What to fix" onClose={() => {}}>
          <p>list</p>
        </SidePanel>
      }
    >
      <div>drawing</div>
    </WithPanel>,
  )
}

describe('SidePanel layout', () => {
  it('is a flex column with a fixed head and a scrolling list region', () => {
    open()
    const aside = screen.getByRole('complementary', { name: 'What to fix' })
    expect(aside.className).toContain('flex-col')
    const head = screen.getByRole('heading', { name: 'What to fix' }).parentElement as HTMLElement
    expect(head.className).toContain('shrink-0')
    const list = screen.getByText('list').parentElement as HTMLElement
    expect(list.className).toContain('overflow-y-auto')
    expect(list.className).toContain('min-h-0')
    expect(list.className).toContain('flex-1')
    expect(list.hasAttribute('data-panel-list')).toBe(true)
  })

  it('does not stretch its row: it is laid over its cell and adds no height', () => {
    const { container } = open()
    const cell = container.querySelector('[data-panel-cell]') as HTMLElement
    expect(cell.className).toContain('relative')
    expect(screen.getByRole('complementary').className).toContain('absolute')
  })

  it('floors the open card at the minimum height, and only while open', () => {
    const { container, rerender } = open()
    const grid = container.firstElementChild as HTMLElement
    expect(grid.style.minHeight).toBe(`${PANEL_MIN_HEIGHT}px`)
    expect(PANEL_MIN_HEIGHT).toBe(360)
    rerender(
      <WithPanel onClose={() => {}} panel={null}>
        <div>drawing</div>
      </WithPanel>,
    )
    expect((container.firstElementChild as HTMLElement).style.minHeight).toBe('')
  })

  it('scrolls the picked issue into view inside the panel, never the page', () => {
    const spy = vi.fn()
    Element.prototype.scrollIntoView = spy
    const edge = { finding_id: 7, title: 'T', severity: 'critical', end: 'a.py:1' }
    render(
      <FixList
        entries={[{ n: 1, edge: edge as never }]}
        findings={new Map()}
        onOpen={() => {}}
        marked={7}
      />,
    )
    expect(spy).toHaveBeenCalledWith({ block: 'nearest' })
  })
})
