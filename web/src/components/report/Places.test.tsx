// Tests for a leaked key's places (report/Places, inside report/Evidence): more than one place
// shows as a list with file and line, short commit, date and whether the key is still in the
// newest commit, each linking to its line; the raw "places" keys never show; one place adds no
// list; malformed places are left out; and a grouped key's location shows its main file.
// Uses: vitest, @testing-library/react, report (Evidence, evidenceFormat, Places).
// Used by: `pnpm test`.
import { render, within } from '@testing-library/react'
import { type EvidenceRow, EvidenceBlock } from './Evidence'
import { formatEvidence } from './evidenceFormat'
import { keyPlaces, shownPlace } from './Places'

const BLOB = 'https://github.com/me/shop/blob'
const place = (file: string, line: number, commit: string, date: string, inNewest?: boolean) => ({
  file,
  line,
  commit,
  date,
  link: `${BLOB}/${commit}/${file}#L${line}`,
  ...(inNewest === undefined ? {} : { in_newest_commit: inNewest }),
})

const places = [
  place('src/ai.ts', 3, 'aaaaaaaaaaaa', '2026-02-01T10:00:00Z', true),
  place('src/ai.ts', 31, 'aaaaaaaaaaaa', '2026-02-01T10:00:00Z', true),
  place('docs/setup.md', 12, 'bbbbbbbbbbbb', '2026-01-05T08:00:00Z', false),
  place('scripts/seed.ts', 5, 'cccccccccccc', '2025-12-24T08:00:00Z'),
]
const evidence = {
  rule: 'openai-api-key',
  ...places[0],
  places,
  places_count: 4,
}

function row(ev: Record<string, unknown>): EvidenceRow {
  return {
    evidence: ev,
    check_id: 'code.secret.openai-api-key',
    source: 'code_scan',
    locations: [],
    count: 1,
  }
}

describe('Places', () => {
  it('lists each place with its line, commit, date and state, linked to its line', () => {
    render(<EvidenceBlock row={row(evidence)} />)
    const block = document.querySelector('[data-places]') as HTMLElement
    expect(within(block).getByText('Found in 4 places')).toBeInTheDocument()
    const rows = [...block.querySelectorAll('[data-place]')] as HTMLElement[]
    expect(rows).toHaveLength(4)
    const first = within(rows[0]).getByRole('link', { name: 'src/ai.ts:3' })
    expect(first).toHaveAttribute('href', `${BLOB}/aaaaaaaaaaaa/src/ai.ts#L3`)
    expect(first.className).toContain('font-mono')
    expect(rows[0]).toHaveTextContent('aaaaaaaaaaaa')
    expect(rows[0]).toHaveTextContent('2026-02-01')
    expect(rows[0]).toHaveTextContent('Still in the newest commit')
    expect(rows[2]).toHaveTextContent('docs/setup.md:12')
    expect(rows[2]).toHaveTextContent('Only in the history')
    // The scan couldn't tell for the last one: it says neither.
    expect(rows[3]).not.toHaveTextContent(/newest commit|history/)
  })

  it('never shows the stored list as a raw key', () => {
    const { facts, blocks } = formatEvidence(row(evidence))
    const labels = [...facts, ...blocks].map((x) => x.label)
    expect(labels).not.toContain('Places')
    expect(labels).not.toContain('Places count')
    expect(facts.find((f) => f.label === 'Still in the newest commit')?.value).toBe('Yes')
    expect(facts.find((f) => f.label === 'File')?.value).toBe('src/ai.ts')
  })

  it('says how many places are not listed when the list was cut', () => {
    render(<EvidenceBlock row={row({ ...evidence, places_count: 31 })} />)
    const block = document.querySelector('[data-places]') as HTMLElement
    expect(within(block).getByText('Found in 31 places')).toBeInTheDocument()
    expect(within(block).getByText('27 more places not listed')).toBeInTheDocument()
  })

  it('adds no list for a key in one place', () => {
    render(<EvidenceBlock row={row({ ...evidence, places: [places[0]], places_count: 1 })} />)
    expect(document.querySelector('[data-places]')).toBeNull()
  })

  it('leaves out what it cannot read and drops links that are not https', () => {
    expect(keyPlaces(null)).toEqual({ places: [], count: 0 })
    expect(keyPlaces({ places: 'x' }).places).toEqual([])
    const read = keyPlaces({
      places: [1, { line: 2 }, { file: 'a.js', line: 2, link: 'javascript:alert(1)' }],
    })
    expect(read.places).toEqual([
      { file: 'a.js', line: 2, commit: undefined, date: undefined, href: undefined },
    ])
    expect(read.count).toBe(1)
  })

  it('shows a grouped key’s location as its main file', () => {
    expect(shownPlace('me/shop#key:0123456789abcdef', evidence)).toBe('me/shop/src/ai.ts')
    expect(shownPlace('me/shop/config.js#4c660e49fd3e:1', evidence)).toBe(
      'me/shop/config.js#4c660e49fd3e:1',
    )
    expect(shownPlace('https://x.example/', null)).toBe('https://x.example/')
  })
})
