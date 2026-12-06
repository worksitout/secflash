// Tests for ChipTabs: one pressed chip (in the shared state-on look), counts inside the chips, a click picks a value, and extra
// children (Clear filters) render in the same row.
// Uses: vitest, testing-library. Used by: pnpm test.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { ChipTabs, TimeRangeTabs } from './chip-tabs'

describe('ChipTabs', () => {
  it('marks the picked chip, shows counts and reports a click', async () => {
    const onChange = vi.fn()
    render(
      <ChipTabs
        label="Severity"
        value="critical"
        onChange={onChange}
        tabs={[
          { value: '', label: 'All', count: 9 },
          { value: 'critical', label: 'Critical', count: 2, severity: 'critical' },
        ]}
      >
        <button type="button">Clear filters</button>
      </ChipTabs>,
    )
    const group = screen.getByRole('group', { name: 'Severity' })
    expect(group).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Critical 2/ })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    expect(screen.getByRole('button', { name: /Critical 2/ })).toHaveClass('state-on')
    expect(screen.getByRole('button', { name: /All 9/ })).toHaveAttribute('aria-pressed', 'false')
    expect(screen.getByRole('button', { name: /All 9/ })).not.toHaveClass('state-on')
    await userEvent.click(screen.getByRole('button', { name: /All 9/ }))
    expect(onChange).toHaveBeenCalledWith('')
    expect(screen.getByRole('button', { name: 'Clear filters' })).toBeInTheDocument()
  })
})

describe('TimeRangeTabs', () => {
  it('offers the ranges it is given, in plain words, and reports a pick in days', async () => {
    const onChange = vi.fn()
    render(<TimeRangeTabs ranges={[30, 90, 365]} value={30} onChange={onChange} />)
    const group = screen.getByRole('group', { name: 'Time range' })
    expect(group.textContent).toBe('Last 30 daysLast 90 daysLast 365 days')
    expect(screen.getByRole('button', { name: 'Last 30 days' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    await userEvent.click(screen.getByRole('button', { name: 'Last 365 days' }))
    expect(onChange).toHaveBeenCalledWith(365)
  })
})
