// Tests for the evidence pack PDF's page: the site, report and lists on top, the table of every
// control, then per control each check that ran with its start time in UTC, how long it took and
// what it saw, and each finding with its code, status and dates; a control with no finding says
// so. It never promises compliance.
// Uses: vitest, @testing-library/react, pages/render/ControlsPack. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import type { ControlsView } from '@/api/controls'
import { ControlsPack } from './ControlsPack'

const VIEW: ControlsView = {
  title: 'NIST SP 800-53 Rev. 5',
  version: '5.2.0',
  cwe_title: 'MITRE CWE',
  cwe_version: '5.0',
  window_days: 30,
  report_id: 'SF-R-0007',
  app: { name: 'Harbor Shop', host: 'shop.example' },
  started_at: '2026-11-26T09:14:00Z',
  finished_at: '2026-11-26T09:24:00Z',
  controls: [
    {
      id: 'CM-6',
      name: 'Configuration Settings',
      family: 'Configuration Management',
      checks: [{ kind: 'headers', label: 'Security headers' }],
      open: 0,
      fixed: 0,
      cwe: [],
      findings: [],
    },
    {
      id: 'SC-8',
      name: 'Transmission Confidentiality and Integrity',
      family: 'System and Communications Protection',
      checks: [{ kind: 'headers', label: 'Security headers' }],
      open: 1,
      fixed: 1,
      cwe: [{ id: 319, name: 'Cleartext Transmission of Sensitive Information' }],
      findings: [
        {
          id: 1,
          code: 'SF-SEC-101',
          title: 'HSTS header missing',
          severity: 'medium',
          status: 'open',
          first_seen: '2026-11-03T08:00:00Z',
          fixed_at: null,
        },
        {
          id: 2,
          code: 'SF-SEC-202',
          title: 'http does not redirect to https',
          severity: 'medium',
          status: 'fixed',
          first_seen: '2026-11-01T08:00:00Z',
          fixed_at: '2026-11-20T08:00:00Z',
        },
      ],
    },
  ],
  runs: [
    {
      kind: 'headers',
      label: 'Security headers',
      started_at: '2026-11-26T09:14:05Z',
      duration_s: 12,
      outcome: 'done',
      note: 'Looked at 3 pages',
    },
  ],
}

const brand = { name: '', logo: null, paper: 'a4' } as const

describe('ControlsPack', () => {
  it('lists every control, then each check and finding under it', () => {
    const { container } = render(<ControlsPack v={VIEW} brand={brand} />)
    expect(screen.getByRole('heading', { level: 1, name: 'Evidence pack' })).toBeInTheDocument()
    expect(screen.getByText('SF-R-0007')).toBeInTheDocument()
    expect(screen.getByText(/NIST SP 800-53 Rev\. 5 · MITRE CWE 5\.0/)).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'By control' })
    expect(
      within(table)
        .getAllByRole('row')
        .map((r) => r.textContent),
    ).toEqual([
      'ControlNameOpenFixed in 30 days',
      'CM-6Configuration Settings00',
      'SC-8Transmission Confidentiality and Integrity11',
    ])
    const sc8 = container.querySelector<HTMLElement>('[data-control="SC-8"]')!
    const lines = within(sc8)
      .getAllByRole('row')
      .map((r) => r.textContent)
    expect(lines).toContain('Security headers26 Nov 2026 09:1412 sLooked at 3 pages')
    expect(lines).toContain('SF-SEC-101HSTS header missingopen3 Nov 2026')
    expect(lines).toContain('SF-SEC-202http does not redirect to httpsfixed1 Nov 202620 Nov 2026')
    expect(sc8.textContent).toContain('CWE-319 Cleartext Transmission of Sensitive Information')
    const cm6 = container.querySelector<HTMLElement>('[data-control="CM-6"]')!
    expect(cm6.textContent).toContain('No open findings, and none fixed in the 30 days')
    expect(container.textContent).not.toMatch(/complian|certified/i)
  })
})
