// Tests for the one search look: SearchInput reports the text after the typing pause (once, not per
// key), clears at once from its X button or Escape, takes a new value from outside (Clear filters)
// and keeps a space just typed when the page trims what it stores; SearchTrigger opens its pop-up
// with the same field look and shows the shortcut.
// Uses: vitest, @testing-library/react, ui/search. Used by: `pnpm test`.
import { act, fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { DEBOUNCE_MS, SearchInput, SearchTrigger } from './search'

function Box({ onChange, trim = false }: { onChange: (q: string) => void; trim?: boolean }) {
  const [q, setQ] = useState('')
  return (
    <>
      <SearchInput
        label="Search issues"
        placeholder="Search title or location"
        value={q}
        onChange={(v) => {
          onChange(v)
          setQ(trim ? v.trim() : v)
        }}
      />
      <button type="button" onClick={() => setQ('')}>
        Clear filters
      </button>
    </>
  )
}

const box = () => screen.getByRole('searchbox', { name: 'Search issues' })
const type = (text: string) => fireEvent.change(box(), { target: { value: text } })

describe('SearchInput', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  it('reports the text once typing pauses', () => {
    const onChange = vi.fn()
    render(<Box onChange={onChange} />)
    type('h')
    type('hs')
    type('hsts')
    expect(onChange).not.toHaveBeenCalled()
    act(() => vi.advanceTimersByTime(DEBOUNCE_MS))
    expect(onChange).toHaveBeenCalledTimes(1)
    expect(onChange).toHaveBeenCalledWith('hsts')
  })

  it('clears at once from the X button and from Escape', () => {
    const onChange = vi.fn()
    render(<Box onChange={onChange} />)
    expect(screen.queryByRole('button', { name: 'Clear search' })).toBeNull()
    type('csp')
    act(() => vi.advanceTimersByTime(DEBOUNCE_MS))
    fireEvent.click(screen.getByRole('button', { name: 'Clear search' }))
    expect(onChange).toHaveBeenLastCalledWith('')
    expect(box()).toHaveValue('')
    type('tls')
    fireEvent.keyDown(box(), { key: 'Escape' })
    expect(onChange).toHaveBeenLastCalledWith('')
    expect(box()).toHaveValue('')
  })

  it('shows a value set from outside, and keeps a space the page trims away', () => {
    render(<Box onChange={() => undefined} trim />)
    type('leak ')
    act(() => vi.advanceTimersByTime(DEBOUNCE_MS))
    expect(box()).toHaveValue('leak ')
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(box()).toHaveValue('')
  })

  it('has the same look on every page: accent field, search icon, 36px high', () => {
    render(<Box onChange={() => undefined} />)
    expect(box()).toHaveClass('h-9', 'border-accent-line', 'bg-accent-surface', 'sf-field')
    expect(box()).toHaveAttribute('placeholder', 'Search title or location')
  })
})

describe('SearchTrigger', () => {
  it('opens its pop-up and shows the shortcut, in the search field look', () => {
    const onClick = vi.fn()
    render(<SearchTrigger text="Search docs" shortcut="Ctrl K" onClick={onClick} />)
    const button = screen.getByRole('button', { name: /Search docs/ })
    expect(button).toHaveClass('h-9', 'border-accent-line', 'bg-accent-surface')
    expect(button).toHaveTextContent('Ctrl K')
    fireEvent.click(button)
    expect(onClick).toHaveBeenCalled()
  })
})
