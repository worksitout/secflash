// Tests for Settings > Appearance: picking a text size sets data-text-size on <html> (none for
// Default) and remembers it in this browser; a saved Larger (a size that is gone) reads as
// Large; the theme choice still works next to it.
// Uses: vitest, @testing-library/react, AppearanceTab, lib/theme. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { applyTextSize, getTextSize } from '@/lib/theme'
import { AppearanceTab } from './AppearanceTab'

afterEach(() => {
  localStorage.clear()
  delete document.documentElement.dataset.textSize
})

describe('Appearance', () => {
  it('sets and remembers the text size', async () => {
    const user = userEvent.setup()
    render(<AppearanceTab />)
    const sizes = screen.getByRole('radiogroup', { name: 'Text size' })
    expect(screen.getByRole('radio', { name: 'Default' })).toHaveAttribute('aria-checked', 'true')
    expect(sizes.querySelectorAll('[role="radio"]')).toHaveLength(3)

    await user.click(screen.getByRole('radio', { name: 'Large' }))
    expect(document.documentElement.dataset.textSize).toBe('large')
    expect(getTextSize()).toBe('large')
    expect(screen.getByRole('radio', { name: 'Large' })).toHaveAttribute('aria-checked', 'true')

    await user.click(screen.getByRole('radio', { name: 'Default' }))
    expect(document.documentElement.dataset.textSize).toBeUndefined()
    expect(getTextSize()).toBe('default')
  })

  it('reads a saved Larger as Large', () => {
    localStorage.setItem('secflash-text-size', 'larger')
    expect(getTextSize()).toBe('large')
    applyTextSize()
    expect(document.documentElement.dataset.textSize).toBe('large')
    render(<AppearanceTab />)
    expect(screen.getByRole('radio', { name: 'Large' })).toHaveAttribute('aria-checked', 'true')
    expect(screen.queryByRole('radio', { name: 'Larger' })).toBeNull()
  })

  it('keeps the theme choice', async () => {
    const user = userEvent.setup()
    render(<AppearanceTab />)
    await user.click(screen.getByRole('radio', { name: 'Light' }))
    expect(document.documentElement.dataset.theme).toBe('light')
  })
})
