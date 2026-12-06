// Tests for a leaked key's status (report/KeyStatus, inside report/Evidence): each status shows
// as its words with a square mark in its own colour, never as a raw key, and nothing shows for a
// finding whose key's service wasn't asked.
// Uses: vitest, @testing-library/react, report (Evidence, evidenceFormat, KeyStatus).
// Used by: `pnpm test`.
import { render } from '@testing-library/react'
import { type EvidenceRow, EvidenceBlock } from './Evidence'
import { formatEvidence } from './evidenceFormat'
import { keyStatus } from './KeyStatus'

function row(ev: Record<string, unknown>): EvidenceRow {
  return {
    evidence: { rule: 'github-pat', file: 'config.js', line: 2, ...ev },
    check_id: 'code.secret.github-pat',
    source: 'code_scan',
    locations: [],
    count: 1,
  }
}

describe('KeyStatus', () => {
  it.each([
    ['works', 'Still works', 'text-critical-text'],
    ['revoked', 'Revoked', 'text-ok-text'],
    ['not_checked', 'Not checked', 'text-muted'],
  ])('shows %s as "%s" with a square mark', (status, words, colour) => {
    render(<EvidenceBlock row={row({ key_status: status })} />)
    const mark = document.querySelector('[data-key-status]') as HTMLElement
    expect(mark).toHaveTextContent(words)
    expect(mark.dataset.keyStatus).toBe(status)
    expect(mark.className).toContain(colour)
    // Plain text with a small square: no pill, no rounding, no border.
    expect(mark.className).not.toMatch(/rounded|border|bg-/)
    const square = mark.querySelector('[aria-hidden]') as HTMLElement
    expect(square.className).toContain('size-2')
    expect(square.className).not.toContain('rounded')
    expect(mark.closest('dd')?.previousElementSibling).toHaveTextContent('Key')
  })

  it('never shows the stored status as a raw fact', () => {
    const { facts, blocks } = formatEvidence(row({ key_status: 'works' }))
    const labels = [...facts, ...blocks].map((x) => x.label.toLowerCase())
    expect(labels.filter((l) => l.includes('status'))).toEqual([])
  })

  it('shows nothing when the service was not asked or the value is unknown', () => {
    render(<EvidenceBlock row={row({})} />)
    expect(document.querySelector('[data-key-status]')).toBeNull()
    expect(keyStatus({ key_status: 'something' })).toBeUndefined()
    expect(keyStatus({ key_status: 3 })).toBeUndefined()
    expect(keyStatus(null)).toBeUndefined()
  })
})
