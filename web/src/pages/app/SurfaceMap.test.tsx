// Tests for the attack surface map on Inventory > Domains, in the DOM: the not-checked empty state,
// a failed load, three names with their fronts, places and ports, 200 names folded, the "Only
// problems" filter, a server opened to its containers, a problem box opening the issue panel, and
// when each part was read. The issue panel is stubbed.
// Uses: vitest, @testing-library/react, SurfaceMap, surfaceMapData. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import type { SurfaceMap as MapData } from '@/api/hooks-inventory'
import { SurfaceMap } from './SurfaceMap'
import { clickTarget, problemIds } from './surfaceMapData'

let query: { data?: MapData; isError?: boolean; error?: unknown }
vi.mock('@/api/hooks-inventory', () => ({ useSurfaceMap: () => query }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => <button>New report</button> }))
vi.mock('./MapIssueSheet', () => ({
  MapIssueSheet: ({ findingId, onClose }: { findingId: number; onClose: () => void }) => (
    <div role="dialog" aria-label={`Issue ${findingId}`}>
      <button onClick={onClose}>Close</button>
    </div>
  ),
}))

type Node = MapData['nodes'][number]
const node = (
  id: string,
  column: Node['column'],
  title: string,
  more: Partial<Node> = {},
): Node => ({
  id,
  column,
  kind: 'name',
  title,
  subtitle: '',
  note: '',
  tone: '',
  mono: false,
  slot: false,
  finding_id: null,
  link: '',
  details: [],
  ...more,
})
const edge = (source: string, target: string, more: Partial<MapData['edges'][number]> = {}) => ({
  id: `${source}>${target}`,
  source,
  target,
  tone: 'neutral' as const,
  style: 'solid' as const,
  ...more,
})
const part = (id: string, label: string, read: boolean, note = '') => ({
  id,
  label,
  state: read ? ('read' as const) : ('not_checked' as const),
  as_of: read ? new Date(Date.now() - 3 * 3_600_000).toISOString() : null,
  note,
})

const THREE: MapData = {
  checked: true,
  domain: 'shop.example',
  as_of: new Date().toISOString(),
  nodes: [
    node('domain', 'domain', 'shop.example', { kind: 'domain', subtitle: '3 names', mono: true }),
    node('name:staging', 'names', 'staging', {
      subtitle: 'Non-production host is public',
      tone: 'warning',
      mono: true,
      finding_id: 7,
    }),
    node('name:api', 'names', 'api', { subtitle: 'Answers', tone: 'ok', mono: true }),
    node('name:www', 'names', 'www', { subtitle: 'This app', tone: 'ok', mono: true }),
    node('front:none', 'front', 'No firewall', {
      kind: 'none',
      subtitle: 'Hetzner: none set',
      slot: true,
    }),
    node('front:cf', 'front', 'Cloudflare', { kind: 'proxy', subtitle: 'Proxied' }),
    node('place:server', 'server', 'web-1', {
      kind: 'server',
      subtitle: '203.0.113.10',
      tone: 'warning',
      link: '/servers/3',
      details: [
        { id: 'c:web', title: 'web', note: '443 open', tone: '', finding_id: null },
        { id: 'c:db', title: 'db', note: '5432 open', tone: 'warning', finding_id: 9 },
      ],
    }),
    node('place:cf', 'server', 'Behind Cloudflare', {
      kind: 'hidden',
      subtitle: 'Origin not visible',
    }),
    node('port:5432', 'answers', '5432 Postgres', {
      kind: 'port',
      subtitle: 'Seen by Shodan',
      tone: 'critical',
      mono: true,
      finding_id: 9,
    }),
    node('port:443', 'answers', '443 HTTPS', {
      kind: 'port',
      subtitle: 'Answered the probe',
      tone: 'ok',
      mono: true,
    }),
    node('port:none', 'answers', 'Not checked', { kind: 'unread', slot: true, tone: 'muted' }),
  ],
  edges: [
    edge('domain', 'name:staging'),
    edge('domain', 'name:api'),
    edge('domain', 'name:www'),
    edge('name:staging', 'front:none'),
    edge('name:api', 'front:none'),
    edge('front:none', 'place:server'),
    edge('name:www', 'front:cf'),
    edge('front:cf', 'place:cf'),
    edge('place:server', 'port:5432', { tone: 'critical' }),
    edge('place:server', 'port:443'),
    edge('place:cf', 'port:none'),
  ],
  parts: [
    part('names', 'Names', true),
    part('front', 'Firewalls and proxies', false),
    part('servers', 'Servers', true, 'Seen from outside only.'),
  ],
  counts: { names: 3, places: 2, ports: 2, problems: 3 },
}

const box = (id: string) => document.querySelector(`[data-map-node="${id}"]`) as HTMLElement
const dimmed = (id: string) => box(id).hasAttribute('data-dimmed')

function show(data?: MapData, more: Partial<typeof query> = {}) {
  query = { data, ...more }
  return render(
    <MemoryRouter initialEntries={['/apps/1/inventory?tab=domains']}>
      <Routes>
        <Route path="/apps/1/inventory" element={<SurfaceMap appId={1} />} />
        <Route path="/servers/3" element={<p>Server page</p>} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('the attack surface map', () => {
  it('says there is no map yet when the check never ran', () => {
    show({ ...THREE, checked: false, nodes: [], edges: [] })
    expect(screen.getByRole('heading', { name: 'No map yet' })).toBeInTheDocument()
    expect(screen.getByText(/attack surface check/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'New report' })).toBeInTheDocument()
    expect(screen.queryByRole('group', { name: 'Attack surface map' })).not.toBeInTheDocument()
  })

  it('says so when the map could not be loaded', () => {
    show(undefined, { isError: true, error: { detail: 'boom' } })
    expect(screen.getByText(/Could not load the attack surface map/i)).toBeInTheDocument()
  })

  it('draws three names in five columns with the counts on top', () => {
    show(THREE)
    const map = screen.getByRole('group', { name: 'Attack surface map' })
    for (const title of [
      'Domain',
      'Names',
      'Firewall or proxy',
      'Server or host',
      'What answers',
    ]) {
      expect(within(map).getByText(title)).toBeInTheDocument()
    }
    expect(screen.getByText('shop.example · 3 names · 2 places · 2 open ports')).toBeInTheDocument()
    expect(
      within(map).getByRole('button', { name: /^Medium, staging, Non-production/ }),
    ).toBeInTheDocument()
    // The gap is an empty slot that says so, and a part nothing read is "Not checked", not fine.
    expect(
      within(map).getByRole('button', { name: /^No firewall, Hetzner: none set/ }),
    ).toBeInTheDocument()
    expect(
      within(map).getByRole('button', { name: /^Not checked, Not checked/ }),
    ).toBeInTheDocument()
    expect(document.querySelectorAll('[data-map-edge]')).toHaveLength(THREE.edges.length)
    const legend = screen.getByRole('list', { name: 'Legend' })
    for (const word of [
      'Critical',
      'Medium',
      'Nothing found',
      'Not checked',
      'Points at nothing',
    ]) {
      expect(within(legend).getByText(word)).toBeInTheDocument()
    }
  })

  it('says when each part was read, or that it was not checked', () => {
    show(THREE)
    const parts = within(screen.getByRole('list', { name: 'When each part was read' }))
    expect(parts.getByText('Names').parentElement).toHaveTextContent('Read 3 hours ago')
    expect(parts.getByText('Firewalls and proxies').parentElement).toHaveTextContent('Not checked')
    expect(parts.getByText('Servers').parentElement).toHaveTextContent('Seen from outside only.')
  })

  it('keeps only the paths with a problem when asked', async () => {
    show(THREE)
    const group = screen.getByRole('group', { name: 'Show' })
    expect(within(group).getByRole('button', { name: /Only problems 3/ })).toBeInTheDocument()
    expect(document.querySelectorAll('[data-dimmed]')).toHaveLength(0)
    await userEvent.click(within(group).getByRole('button', { name: /Only problems/ }))
    for (const id of [
      'domain',
      'name:staging',
      'name:api',
      'front:none',
      'place:server',
      'port:5432',
    ]) {
      expect(dimmed(id), id).toBe(false)
    }
    for (const id of ['name:www', 'front:cf', 'place:cf', 'port:none']) {
      expect(dimmed(id), id).toBe(true)
    }
    await userEvent.click(within(group).getByRole('button', { name: 'Everything' }))
    expect(document.querySelectorAll('[data-dimmed]')).toHaveLength(0)
  })

  it('says nothing needs fixing when only problems is on and there are none', async () => {
    const fine = {
      ...THREE,
      nodes: THREE.nodes.map((n) => ({
        ...n,
        tone: n.tone === 'muted' ? n.tone : ('ok' as const),
      })),
      counts: { ...THREE.counts, problems: 0 },
    }
    show(fine)
    await userEvent.click(screen.getByRole('button', { name: /Only problems 0/ }))
    expect(screen.getByText('Nothing on the map needs fixing.')).toBeInTheDocument()
    expect(document.querySelectorAll('[data-dimmed]')).toHaveLength(0)
  })

  it('opens the issue panel from a box with a problem and gives nothing for a fine one', async () => {
    show(THREE)
    await userEvent.click(screen.getByRole('button', { name: /^Critical, 5432 Postgres/ }))
    expect(screen.getByRole('dialog', { name: 'Issue 9' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Close' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /^Nothing found, api/ }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('opens a server in place to its containers, one level, with its own issues and page', async () => {
    show(THREE)
    const head = screen.getByRole('button', { name: /^Medium, web-1/ })
    expect(head).toHaveAttribute('aria-expanded', 'false')
    await userEvent.click(head)
    const inside = within(screen.getByRole('list', { name: 'Inside web-1' }))
    expect(inside.getAllByRole('listitem')).toHaveLength(3)
    expect(inside.getByText('5432 open')).toBeInTheDocument()
    // A container row is plain text unless it has an issue; no box opens inside a box.
    expect(inside.queryByRole('button', { name: /web/ })).not.toBeInTheDocument()
    await userEvent.click(inside.getByRole('button', { name: /db/ }))
    expect(screen.getByRole('dialog', { name: 'Issue 9' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Close' }))
    await userEvent.click(inside.getByRole('button', { name: 'Open the server page' }))
    expect(screen.getByText('Server page')).toBeInTheDocument()
  })

  it('stays small with 200 names: folds open to their names and the map scrolls inside the card', async () => {
    const many: MapData = {
      ...THREE,
      nodes: [
        ...THREE.nodes,
        node('fold:place', 'names', '+ 150 names', {
          kind: 'fold',
          subtitle: 'Nothing found',
          tone: 'ok',
          details: Array.from({ length: 30 }, (_, i) => ({
            id: `f:${i}`,
            title: `n${i}`,
            note: '',
            tone: '' as const,
            finding_id: null,
          })),
        }),
        node('fold:quiet', 'names', '+ 47 names', {
          kind: 'fold',
          subtitle: 'Unused',
          tone: 'muted',
        }),
      ],
      edges: [...THREE.edges, edge('domain', 'fold:place'), edge('fold:place', 'front:none')],
      counts: { names: 200, places: 2, ports: 2, problems: 3 },
    }
    show(many)
    expect(screen.getByText(/200 names/)).toBeInTheDocument()
    const map = screen.getByRole('group', { name: 'Attack surface map' })
    expect(map.style.maxHeight).toBe('640px')
    expect(within(map).getAllByRole('button').length).toBeLessThan(20)
    await userEvent.click(within(map).getByRole('button', { name: /^Nothing found, \+ 150 names/ }))
    const names = screen.getByRole('list', { name: 'Inside + 150 names' })
    expect(within(names).getAllByRole('listitem')).toHaveLength(30)
  })
})

describe('surfaceMapData', () => {
  it('finds the problems and what a click means', () => {
    expect(problemIds(THREE)).toEqual(['name:staging', 'place:server', 'port:5432'])
    expect(clickTarget(THREE, 'port:5432')).toEqual({ finding: 9 })
    expect(clickTarget(THREE, 'finding:9')).toEqual({ finding: 9 })
    expect(clickTarget(THREE, 'link:/servers/3')).toEqual({ to: '/servers/3' })
    expect(clickTarget(THREE, 'name:api')).toBeNull()
  })
})
