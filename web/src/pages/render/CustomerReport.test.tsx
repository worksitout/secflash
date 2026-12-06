// Tests for the customer version's page, with the data the API builds from the large report
// fixture (render/fixtures/customer.json; tests/test_report_customer.py fails when it drifts):
// the site, date and report id, the overall score and the issue counts (with how many are at each
// confidence level), each area with its score,
// counts and parts, every check with how it ended, what the summary is and is not; no finding of
// the full report shows anywhere; the admin's name and logo or SecFlash's wordmark; the page
// footer; a report with nothing scored or with groups that were not checked.
// Uses: vitest, @testing-library/react, render (CustomerReport, PdfFrame), report fixtures.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import type { ReportData, Row } from '@/api/report'
import type { CustomerReport, PdfBrand } from '@/api/render'
import large from '@/components/report/fixtures/large.json'
import { subsOf } from '@/components/report/util'
import { CustomerReportPage } from './CustomerReport'
import { cssString, pageRule } from './PdfFrame'
import fixture from './fixtures/customer.json'

const c = fixture as unknown as CustomerReport
const plain: PdfBrand = { name: '', logo: null, paper: 'a4' }
const show = (data: CustomerReport = c, brand: PdfBrand = plain) =>
  render(<CustomerReportPage c={data} brand={brand} />)

describe('customer report page', () => {
  it('says which site was tested, when, and the result', () => {
    show()
    expect(screen.getByRole('heading', { level: 1, name: 'Security test summary' })).toBeVisible()
    const text = document.body.textContent ?? ''
    expect(text).toContain('example-shop.com')
    expect(text).toContain('Tested on18 October 2026')
    expect(text).toContain('SF-R-0002')
    const result = screen.getByRole('region', { name: 'Result' })
    expect(result).toHaveTextContent('76 out of 100')
    expect(result).toHaveTextContent('The average of the 4 areas checked.')
    const rows = within(result).getAllByRole('listitem')
    expect(rows.map((li) => li.textContent)).toEqual([
      'Fix now0Serious. Should be fixed right away.',
      'Fix soon7Should be fixed, but is not urgent.5 proven, 1 strong, 1 plausible',
      'Good to know29A note. Nothing has to be fixed.10 proven, 9 strong, 7 plausible, 3 weak',
    ])
    expect(result).toHaveTextContent('Overall 76 out of 100: Security 56')
  })

  it('shows each area with its score, counts and parts', () => {
    show()
    const security = screen.getByRole('heading', { level: 3, name: 'Security' }).closest('div')
      ?.parentElement as HTMLElement
    expect(security).toHaveTextContent('56 out of 100')
    expect(security).toHaveTextContent('Fix now0')
    expect(security).toHaveTextContent('Fix soon2')
    expect(security).toHaveTextContent('Good to know20')
    expect(security).toHaveTextContent('Passed27')
    const parts = within(security).getAllByRole('listitem')
    expect(parts.map((li) => li.textContent)).toEqual([
      'Security headersChecked',
      'Encryption (TLS)Checked',
      'Firewall and hostingChecked',
      'Third-party scriptsChecked',
      'Privacy and cookiesChecked',
      'Attack tests (ZAP)Checked',
      'CodeCrashed',
    ])
    expect(screen.getAllByRole('heading', { level: 3 }).map((h) => h.textContent)).toEqual([
      'Security',
      'Exposure',
      'Speed',
      'Email and domain',
    ])
  })

  it('lists every check that ran, how it tests and how it ended', () => {
    show()
    const table = screen.getByRole('table')
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(16)
    expect(rows[0]).toHaveTextContent('Security headersLooks onlyDone')
    const load = within(table).getByText('Load test (Locust)').closest('tr')
    expect(load).toHaveTextContent('Sends test attacks or loadStopped')
    expect(document.body).toHaveTextContent(
      '16 checks ran on 18 October 2026, from 10:19 to 10:36 UTC.',
    )
    // Only the outcomes that happened are explained.
    expect(document.body).toHaveTextContent('Partial: the check ran but could not finish')
    expect(document.body).toHaveTextContent('Crashed: the check did not run to the end')
    expect(document.body).not.toHaveTextContent('Needs setup:')
  })

  it('says what it is, and never that the site is safe', () => {
    show()
    const about = screen.getByRole('heading', { name: 'What this summary is' }).closest('section')
    expect(about).toHaveTextContent('It does not say the site has no security problems.')
    expect(about).toHaveTextContent('They do not replace a test done by a person')
    const text = (document.body.textContent ?? '').toLowerCase()
    for (const claim of [' safe', 'secure.', 'is secure', 'certified', 'guarantee', 'no risk'])
      expect(text).not.toContain(claim)
  })

  it('shows nothing the full report found', () => {
    show()
    const text = document.body.textContent ?? ''
    const report = large as unknown as ReportData
    const rows: Row[] = report.groups.flatMap((g) =>
      [...(g.devices ?? []).flatMap((d) => d.subgroups), ...subsOf(g)].flatMap((s) => s.rows),
    )
    expect(rows.length).toBeGreaterThan(30)
    for (const row of rows) {
      expect(text).not.toContain(row.title)
      expect(text).not.toContain(row.code)
      // A finding on the site as a whole is located at the bare host, which the summary names.
      for (const place of row.locations.filter((p) => p.includes('/') || p !== c.app.host))
        expect(text).not.toContain(place)
    }
    expect(text).not.toContain('https://')
    expect(text).not.toContain('Git clone')
    expect(document.querySelector('a')).toBeNull()
  })

  it('shows SecFlash’s wordmark, or the name and logo an admin set', () => {
    const { unmount } = show()
    expect(screen.getByText('SecFlash', { selector: 'header *' })).toBeVisible()
    unmount()
    show(c, { name: 'Northwind Security', logo: 'data:image/png;base64,AAAA', paper: 'letter' })
    const header = document.querySelector('header') as HTMLElement
    expect(header).toHaveTextContent('Northwind Security')
    expect(header).not.toHaveTextContent('SecFlash')
    expect(header.querySelector('img')).toHaveAttribute('src', 'data:image/png;base64,AAAA')
  })

  it('handles a report with no score and groups that were not checked', () => {
    show({
      ...c,
      overall: { score: null, groups_counted: 0, groups_total: 4 },
      groups: [{ ...c.groups[0], score: null }],
      not_checked: ['Speed'],
      checks: c.checks.slice(0, 1),
      summary: [],
    })
    expect(screen.getByRole('region', { name: 'Result' })).toHaveTextContent(
      'No area that was checked has a score.',
    )
    expect(
      screen.getByRole('heading', { level: 3, name: 'Security' }).parentElement,
    ).toHaveTextContent('No score')
    const speed = screen.getByRole('heading', { level: 3, name: 'Speed' }).parentElement
    expect(speed).toHaveTextContent('Not checked in this test')
    expect(document.body).toHaveTextContent('1 check ran on')
  })

  it('names a repo-only app by its name and counts areas out of the total', () => {
    show({
      ...c,
      app: { name: 'Shop backend', host: '' },
      overall: { score: 60, groups_counted: 1, groups_total: 4 },
    })
    expect(document.body).toHaveTextContent('Shop backend')
    expect(document.body).toHaveTextContent('The average of the 1 area checked, out of 4.')
  })
})

describe('pdf page rule', () => {
  it('puts the footer and the page numbers in the page margin', () => {
    show()
    const css = document.querySelector('[data-pdf] style')?.textContent ?? ''
    expect(css).toContain('@bottom-right { content: "Page " counter(page) " of " counter(pages)')
    expect(css).toContain('SF-R-0002 · example-shop.com · 18 October 2026')
  })

  it('writes anything that could break out of the CSS string as a code', () => {
    expect(cssString('Acme (EU) · 2026')).toBe('"Acme (EU) · 2026"')
    const hostile = cssString('x"; } body { display: none } /* \\ \n')
    expect(hostile.slice(1, -1)).not.toMatch(/["{};\n*/]|\\(?![0-9a-f]+ )/)
    expect(pageRule('a"b')).toContain('content: "a\\22 b"')
  })
})
