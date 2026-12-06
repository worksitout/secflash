// Tests for dependency risk in the dashboard: the KEV and EPSS evidence labels (report/
// evidenceFormat), the Code subgroup's SBOM row with its download link (report/Subgroup), and
// Download SBOM in the Security page's Code section only when the newest code scan stored one.
// Uses: vitest, @testing-library/react, react-router, TanStack Query, report (Subgroup,
// evidenceFormat), pages/app/CodeSection, the large report fixture. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router'
import type { ReportData, Row, Sub } from '@/api/report'
import type { App } from '@/api/types'
import { CodeSection } from '@/pages/app/CodeSection'
import { formatEvidence } from './evidenceFormat'
import large from './fixtures/large.json'
import { SbomRow } from './Subgroup'
import { allRows } from './util'

const base = allRows(large as unknown as ReportData)[0].row

function wrap(node: ReactNode) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('Dependency risk', () => {
  it('labels EPSS and the CISA KEV entries', () => {
    const row = {
      ...base,
      code: 'SF-SEC-712',
      evidence: {
        package: 'lodash',
        epss_percent: 4.567,
        epss_percentile: 88.8,
        kev_added: '2026-09-01',
        kev_due: '2026-09-22',
        kev: [
          {
            cve: 'CVE-2021-23337',
            name: 'Lodash Command Injection',
            added: '2026-09-01',
            due: '2026-09-22',
            ransomware: true,
          },
        ],
      },
    } as Row
    const out = formatEvidence(row)
    const facts = Object.fromEntries(out.facts.map((f) => [f.label, f.value]))
    expect(facts).toMatchObject({
      'Chance of attack in 30 days (EPSS)': '4.57%',
      'Likelier than (EPSS percentile)': '88.8% of CVEs',
      'On CISA’s exploited list since': '2026-09-01',
      'CISA due date': '2026-09-22',
    })
    const kev = out.facts.find((f) => f.label === 'Exploited (CISA KEV)')
    expect(kev?.value ?? out.blocks.find((b) => b.label === 'Exploited (CISA KEV)')?.text).toBe(
      'CVE-2021-23337 · Lodash Command Injection · added 2026-09-01 · due 2026-09-22 · used by ransomware',
    )
  })

  it('lists every vulnerable version of a package on its own line', () => {
    const row = {
      ...base,
      evidence: {
        package: 'left-pad',
        version: '1.0.0, 2.4.0',
        versions: [
          {
            version: '1.0.0',
            severity: 'medium',
            ids: ['GHSA-1', 'GHSA-3'],
            fixed_in: ['1.0.3'],
            dev_only: true,
          },
          { version: '2.4.0', severity: 'medium', ids: ['GHSA-2'], fixed_in: [] },
        ],
      },
    } as Row
    const out = formatEvidence(row)
    expect(out.blocks.find((b) => b.label === 'Vulnerable versions')?.text).toBe(
      '1.0.0 · 2 holes (GHSA-1, GHSA-3) · fixed in 1.0.3 · dev only\n2.4.0 · 1 hole (GHSA-2) · no fix yet',
    )
    // A row that only names its versions (the KEV row) lists them plainly.
    const kev = { ...base, evidence: { versions: [{ version: '1.0.0' }, { version: '2.4.0' }] } }
    expect(formatEvidence(kev as Row).blocks[0].text).toBe('1.0.0\n2.4.0')
  })

  it('shows the SBOM row with its download link', () => {
    const sub = { sbom: { packages: 1, licenses: 3, href: '/api/apps/7/sbom' } } as Sub
    wrap(<SbomRow sbom={sub.sbom!} />)
    expect(screen.getByText(/1 package, 3 licences/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Download SBOM/ })).toHaveAttribute(
      'href',
      '/api/apps/7/sbom',
    )
  })

  it('offers Download SBOM in the Code section only when one was stored', () => {
    const app = { id: 7, repo: 'me/shop', repo_branch: '' } as unknown as App
    const props = { app, items: [], loading: false, query: [], search: '' }
    const { unmount } = wrap(
      <CodeSection {...props} sbom={{ packages: 12, licenses: 4, stored: true }} />,
    )
    expect(screen.getByRole('link', { name: /Download SBOM/ })).toHaveAttribute(
      'href',
      '/api/apps/7/sbom',
    )
    expect(screen.getByText(/12 packages, 4 licences/)).toBeInTheDocument()
    unmount()
    wrap(<CodeSection {...props} sbom={{ packages: 12, licenses: 4, stored: false }} />)
    expect(screen.queryByRole('link', { name: /Download SBOM/ })).not.toBeInTheDocument()
  })
})
