// Tests for the solid status labels: StatusBadge and OutcomePill keep their words and their
// status-to-colour mapping, drawn as a square filled label (SolidLabel) with no dot inside.
// Uses: vitest, @testing-library/react, StatusBadge, SolidLabel, report/Outcome.
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import type { Outcome } from '@/api/report'
import { OutcomePill } from './report/Outcome'
import { SolidLabel } from './SolidLabel'
import { StatusBadge } from './StatusBadge'

vi.mock('@/api/hooks', () => ({ useStartScan: () => ({ mutate: () => {}, isPending: false }) }))

describe('SolidLabel', () => {
  it.each([
    ['ok', 'bg-ok-fill', 'text-on-fill'],
    ['critical', 'bg-critical-fill', 'text-on-fill'],
    ['info', 'bg-info-fill', 'text-on-fill'],
    ['medium', 'bg-medium-fill', 'text-on-medium-fill'],
    ['neutral', 'bg-raised', 'text-fg'],
  ] as const)('fills a %s label with its own colour', (tone, bg, text) => {
    render(<SolidLabel tone={tone}>Word</SolidLabel>)
    const label = screen.getByText('Word')
    expect(label).toHaveClass(bg, text, 'rounded-label', 'font-semibold')
    expect(label).not.toHaveClass('rounded-full')
  })

  it('keeps a border only on the neutral label', () => {
    render(
      <>
        <SolidLabel tone="neutral">Quiet</SolidLabel>
        <SolidLabel tone="ok">Loud</SolidLabel>
      </>,
    )
    expect(screen.getByText('Quiet')).toHaveClass('border', 'border-line')
    expect(screen.getByText('Loud')).not.toHaveClass('border')
  })
})

describe('StatusBadge', () => {
  it.each([
    ['active', 'Active', 'ok'],
    ['done', 'Done', 'ok'],
    ['pending', 'Pending', 'info'],
    ['running', 'Running', 'info'],
    ['failed', 'Failed', 'critical'],
    ['paused', 'Paused', 'neutral'],
    ['cancelled', 'Cancelled', 'neutral'],
  ])('shows %s as %s on a %s label', (status, word, tone) => {
    render(<StatusBadge status={status} />)
    const label = screen.getByText(word)
    expect(label).toHaveAttribute('data-tone', tone)
    expect(label.querySelector('span')).toBeNull()
  })

  it('shows an unknown status as its own word on a neutral label', () => {
    render(<StatusBadge status="mystery" />)
    expect(screen.getByText('mystery')).toHaveAttribute('data-tone', 'neutral')
  })
})

describe('OutcomePill', () => {
  it.each([
    ['blocked', "Couldn't check", 'medium'],
    ['crashed', 'Crashed', 'critical'],
    ['setup', 'Needs setup', 'info'],
    ['not_applicable', 'Not applicable', 'neutral'],
  ] as const)('marks a %s check with its label', (kind, label, tone) => {
    render(<OutcomePill outcome={{ kind, label } as Outcome} />)
    expect(screen.getByText(label)).toHaveAttribute('data-tone', tone)
  })
})
