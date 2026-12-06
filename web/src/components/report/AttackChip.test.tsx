// Tests for the ATT&CK technique chip: it names its technique, links to MITRE's page, says in its
// tooltip that it is a label and not proof, shows beside the OWASP chip in the code panel and in an
// issue panel, and is absent where a code has no technique or the ID isn't one we ship.
// Uses: vitest, @testing-library/react, react-router, report/Codes, codes/CodeSheet, IssueSheet,
// lib/issueCodes. Used by: `pnpm test`.
import { act, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { CodeSheet } from '@/components/codes/CodeSheet'
import { IssueDetails } from '@/components/IssueSheet'
import {
  ATTACK_TECHNIQUES,
  ATTACK_VERSION,
  ISSUE_CODES,
  attackInfo,
  codeInfo,
} from '@/lib/issueCodes'
import { AttackChip } from './Codes'

describe('the technique table', () => {
  it('holds only techniques a code uses, each with its page on MITRE', () => {
    const used = new Set(ISSUE_CODES.flatMap((c) => c.attack))
    expect(new Set(ATTACK_TECHNIQUES.map((t) => t.id))).toEqual(used)
    expect(ATTACK_VERSION).toMatch(/^\d+\.\d+$/)
    for (const t of ATTACK_TECHNIQUES) {
      expect(t.id).toMatch(/^T\d{4}(\.\d{3})?$/)
      expect(t.url).toBe(`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`)
    }
  })

  it('labels every detection code', () => {
    const codes = ISSUE_CODES.filter((c) => c.group === 'detections' && c.code !== 'SF-DET-099')
    // 12 from the host watch's files and ports, 11 from its logins, CPU and connections, and 10
    // from the site content watch, and 3 from the malware watch.
    expect(codes.length).toBe(36)
    for (const c of codes) expect(c.attack.length, c.code).toBeGreaterThan(0)
  })
})

describe('AttackChip', () => {
  it('links to the technique’s page and explains itself on focus', async () => {
    render(<AttackChip id="T1098.004" />)
    const chip = screen.getByRole('link', { name: 'ATT&CK T1098.004 SSH Authorized Keys' })
    expect(chip).toHaveAttribute('href', 'https://attack.mitre.org/techniques/T1098/004/')
    expect(chip).toHaveAttribute('target', '_blank')
    expect(chip).toHaveTextContent('ATT&CK T1098.004')
    act(() => chip.focus())
    const tip = await screen.findByRole('tooltip')
    expect(tip).toHaveTextContent('T1098.004 SSH Authorized Keys')
    expect(tip).toHaveTextContent('A label, not proof of an attack.')
  })

  it('shows nothing for an ID we don’t ship', () => {
    expect(attackInfo('T9999')).toBeUndefined()
    const { container } = render(<AttackChip id="T9999" />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('where the chip shows', () => {
  it('sits beside the OWASP chip in the code panel', () => {
    render(
      <MemoryRouter>
        <CodeSheet code="SF-SRV-303" open onOpenChange={() => {}} />
      </MemoryRouter>,
    )
    const panel = within(screen.getByRole('dialog'))
    expect(codeInfo('SF-SRV-303')?.attack).toEqual(['T1548.003'])
    expect(panel.getByRole('link', { name: /^OWASP A01/ })).toBeInTheDocument()
    expect(panel.getByRole('link', { name: /^ATT&CK T1548.003/ })).toHaveAttribute(
      'href',
      'https://attack.mitre.org/techniques/T1548/003/',
    )
  })

  it('sits beside the OWASP chip in a server or hosting issue panel', () => {
    const { container } = render(<IssueDetails code="SF-CLD-102" summary="Port 5432 is open." />)
    const labels = container.querySelector('[data-labels]') as HTMLElement
    expect(within(labels).getByRole('link', { name: /^OWASP A02/ })).toBeInTheDocument()
    expect(within(labels).getByRole('link', { name: /^ATT&CK T1133/ })).toBeInTheDocument()
  })

  it('is left out when the code has no technique or label at all', () => {
    expect(codeInfo('SF-SRV-601')?.attack).toEqual([])
    const { container } = render(<IssueDetails code="SF-SRV-601" />)
    expect(container.querySelector('[data-attack-chip]')).toBeNull()
  })
})
