// Tests for EmptyState and StateNote (the state colour map's tones) and the score colour rule (90+ green, 50-89 orange, under 50 red).
// Uses: vitest, @testing-library/react, EmptyState (StateNote), ScoreTile. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { Globe } from 'lucide-react'
import { EmptyState, StateNote } from './EmptyState'
import { scoreSeverity } from './ScoreTile'

describe('EmptyState', () => {
  it('shows the title, the text and the one button', () => {
    render(
      <EmptyState
        icon={Globe}
        title="Add your first app"
        text="Paste an address."
        action={<button>Add</button>}
      />,
    )
    expect(screen.getByRole('heading', { name: 'Add your first app' })).toBeInTheDocument()
    expect(screen.getByText('Paste an address.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add' })).toBeInTheDocument()
  })

  it('is neutral by default; good gets the faint ok tint, error the red words', () => {
    const { container, rerender } = render(<EmptyState icon={Globe} title="No apps" text="." />)
    expect(container.firstElementChild).toHaveAttribute('data-tone', 'neutral')
    rerender(<EmptyState tone="good" icon={Globe} title="Nothing to fix" text="." />)
    expect(container.firstElementChild?.className).toContain('bg-ok-surface')
    rerender(<EmptyState tone="error" icon={Globe} title="Failed" text="." />)
    expect(screen.getByRole('heading', { name: 'Failed' }).className).toContain(
      'text-critical-text',
    )
  })
})

describe('StateNote', () => {
  it('shows the words with the tone on the line', () => {
    render(<StateNote tone="good">Nothing worth stealing found.</StateNote>)
    const line = screen.getByText('Nothing worth stealing found.').closest('p')
    expect(line).toHaveAttribute('data-tone', 'good')
  })

  it('is a flat tinted band, with no line, when it is a strip', () => {
    render(
      <StateNote tone="info" strip>
        It polls.
      </StateNote>,
    )
    const line = screen.getByText('It polls.').closest('p')
    expect(line).toHaveAttribute('data-strip', 'true')
    expect(line).toHaveClass('bg-info-surface')
    expect(line?.className).not.toMatch(/border|shadow/)
  })
})

describe('scoreSeverity', () => {
  it('maps scores to the scale', () => {
    expect(scoreSeverity(95)).toBe('ok')
    expect(scoreSeverity(90)).toBe('ok')
    expect(scoreSeverity(89)).toBe('medium')
    expect(scoreSeverity(50)).toBe('medium')
    expect(scoreSeverity(49)).toBe('critical')
  })
})
