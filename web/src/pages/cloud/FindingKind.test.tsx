// Tests for one row per kind of finding on an account's card: many findings of one kind are one
// row with the count and the worst severity, it opens in place to the findings (each still opening
// its panel and offering Mark as expected) a page at a time, a kind found once and a finding with
// no kind stay plain rows, the card's footer counts rows, two projects stay two rows, and the
// rows are worst first.
// Uses: vitest, @testing-library/react, CloudPage, findingKinds, overviewFixture.
// Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { CloudFinding, CloudProvider } from '@/api/hooks-cloud'
import { CloudPage } from './CloudPage'
import { isKind, kindRows } from './findingKinds'
import { overviewOf } from './overviewFixture'

let rows: unknown[] = []

vi.mock('@/api/hooks-cloud', () => ({
  useCloud: () => ({ data: rows, isLoading: false }),
  useRunCloudCheck: () => ({ mutate: vi.fn(), isPending: false }),
  useCloudCheckWait: () => ({ waiting: false, wait: vi.fn() }),
  useRepoScans: () => ({ isLoading: false, data: [] }),
  cloudStamp: () => '',
  useCloudOverview: () => ({ isLoading: false, data: overviewOf(rows as CloudProvider[], {}) }),
}))

const NAME = 'Any user can run a privileged function'

/** One function the advisor flagged, as /api/cloud sends it. */
const definer = (n: number, over: Partial<CloudFinding> = {}): CloudFinding => ({
  check_id: `cloud.supabase.authenticated_security_definer_function_executable.fn_${n}`,
  code: 'SF-CLD-510',
  severity: 'medium',
  title: `Shop: Signed-In Users Can Execute fn_${n}`,
  location: 'supabase:Shop',
  summary: `Function fn_${n} runs with its owner's rights.`,
  fix: `Revoke execute on fn_${n}.`,
  kind: 'SF-CLD-510|supabase:Shop',
  kind_name: NAME,
  kind_unit: 'functions',
  kind_where: 'supabase:Shop',
  ...over,
})

const backup: CloudFinding = {
  check_id: 'cloud.supabase.no_backup.abc',
  code: 'SF-CLD-525',
  severity: 'medium',
  title: 'Shop: the database has no backup',
  location: 'supabase:Shop',
  kind: 'SF-CLD-525|supabase:Shop',
  kind_name: 'Supabase database has no recent backup',
  kind_unit: '',
  kind_where: 'supabase:Shop',
}

/** A finding with no kind: an unknown check, or an API older than the page. */
const plain = (n: number): CloudFinding => ({
  check_id: `cloud.supabase.odd_${n}`,
  code: 'SF-CLD-599',
  severity: 'info',
  title: `Odd finding ${n}`,
  location: 'supabase:Shop',
})

const show = (findings: CloudFinding[]) => {
  rows = [
    {
      provider: 'supabase',
      name: 'Supabase',
      connected: true,
      status: 'done',
      error: '',
      checked_at: '2026-11-06T10:00:00Z',
      findings,
    },
  ]
  render(
    <MemoryRouter initialEntries={['/cloud?part=accounts&account=supabase']}>
      <CloudPage />
    </MemoryRouter>,
  )
  const region = screen.getByRole('region', { name: 'Supabase' })
  return { region, card: within(region) }
}

const kindButton = (card: ReturnType<typeof within>) =>
  card.getByRole('button', { name: new RegExp(NAME) })

describe('One row per kind of finding', () => {
  it('lists many findings of one kind as one row with the count and the worst severity', () => {
    const many = Array.from({ length: 30 }, (_, n) =>
      definer(n + 1, n === 17 ? { severity: 'critical' } : {}),
    )
    const { region, card } = show([...many, backup, plain(1)])
    expect(region.querySelectorAll('[data-kind-row]')).toHaveLength(1)
    const row = kindButton(card)
    expect(row).toHaveAttribute('aria-expanded', 'false')
    expect(row).toHaveTextContent('30 functions')
    expect(row).toHaveTextContent('supabase:Shop')
    expect(row).toHaveTextContent('Critical')
    expect(card.queryByText(/Signed-In Users Can Execute/)).toBeNull()
    // Three rows in all, so nothing to page.
    expect(region.querySelector('[data-list-footer]')).toBeNull()
  })

  it('opens in place to the findings, a page at a time, each with its panel and its mark', () => {
    const many = Array.from({ length: 30 }, (_, n) => definer(n + 1))
    const { card } = show(many)
    fireEvent.click(kindButton(card))
    expect(kindButton(card)).toHaveAttribute('aria-expanded', 'true')
    expect(screen.queryByRole('dialog')).toBeNull()
    const inside = within(card.getByRole('group', { name: NAME }))
    expect(inside.getByText('Shop: Signed-In Users Can Execute fn_25')).toBeInTheDocument()
    expect(inside.queryByText('Shop: Signed-In Users Can Execute fn_26')).toBeNull()
    expect(inside.getByText('Showing 25 of 30')).toBeInTheDocument()
    expect(inside.getAllByRole('button', { name: 'Mark as expected' })).toHaveLength(25)
    fireEvent.click(inside.getByRole('button', { name: 'Load more' }))
    expect(inside.getByText('Shop: Signed-In Users Can Execute fn_30')).toBeInTheDocument()
    fireEvent.click(inside.getByRole('button', { name: /Signed-In Users Can Execute fn_3(?!\d)/ }))
    expect(
      within(screen.getByRole('dialog')).getByText('Revoke execute on fn_3.'),
    ).toBeInTheDocument()
  })

  it('closes again on a second click', () => {
    const { card } = show([definer(1), definer(2)])
    fireEvent.click(kindButton(card))
    expect(card.getByText('Shop: Signed-In Users Can Execute fn_1')).toBeInTheDocument()
    fireEvent.click(kindButton(card))
    expect(card.queryByText('Shop: Signed-In Users Can Execute fn_1')).toBeNull()
  })

  it('keeps a kind found once, and a finding with no kind, as the plain rows they were', () => {
    const { region, card } = show([definer(1), backup, plain(1), plain(2)])
    expect(region.querySelectorAll('[data-kind-row]')).toHaveLength(0)
    expect(region.querySelectorAll('[data-issue-line]')).toHaveLength(4)
    expect(card.queryByText(NAME)).toBeNull()
    fireEvent.click(card.getByRole('button', { name: /Signed-In Users Can Execute fn_1/ }))
    expect(
      within(screen.getByRole('dialog')).getByText('Revoke execute on fn_1.'),
    ).toBeInTheDocument()
  })

  it('counts a kind as one row in the card’s footer', () => {
    const many = Array.from({ length: 40 }, (_, n) => definer(n + 1))
    const singles = Array.from({ length: 26 }, (_, n) => plain(n + 1))
    const { region, card } = show([...many, ...singles])
    expect(card.getByText('Showing 25 of 27')).toBeInTheDocument()
    expect(region.querySelectorAll('[data-kind-row]')).toHaveLength(1)
    expect(region.querySelectorAll('[data-issue-line]')).toHaveLength(24)
    fireEvent.click(card.getByRole('button', { name: 'Load more' }))
    expect(card.getByText('Showing 27 of 27')).toBeInTheDocument()
  })

  it('keeps two projects as two rows, each with its project', () => {
    const blog = (n: number) =>
      definer(n, {
        check_id: `cloud.supabase.authenticated_security_definer_function_executable.blog_${n}`,
        location: 'supabase:Blog',
        kind: 'SF-CLD-510|supabase:Blog',
        kind_where: 'supabase:Blog',
      })
    const { card } = show([definer(1), definer(2), blog(1), blog(2), blog(3)])
    const [shop, other] = card.getAllByRole('button', { name: new RegExp(NAME) })
    expect(shop).toHaveTextContent('2 functions')
    expect(shop).toHaveTextContent('supabase:Shop')
    expect(other).toHaveTextContent('3 functions')
    expect(other).toHaveTextContent('supabase:Blog')
  })

  it('says a plain count for a kind whose unit is not known', () => {
    const two = [backup, { ...backup, check_id: 'cloud.supabase.no_backup.def' }]
    const { card } = show(two)
    expect(card.getByRole('button', { name: /no recent backup/ })).toHaveTextContent('2 findings')
  })

  it('orders rows worst first and keeps the order within one severity', () => {
    const late = definer(9, { severity: 'critical' })
    const out = kindRows([plain(1), backup, definer(1), plain(2), definer(2), late])
    expect(out.map((r) => (isKind(r) ? `${r.name} (${r.items.length})` : r.title))).toEqual([
      `${NAME} (3)`,
      'Shop: the database has no backup',
      'Odd finding 1',
      'Odd finding 2',
    ])
    const [kind] = out
    expect(isKind(kind) && kind.severity).toBe('critical')
    expect(isKind(kind) && kind.items[0]).toBe(late)
  })
})
