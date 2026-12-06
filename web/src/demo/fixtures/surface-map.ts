// The demo's attack surface map for the shop: its names, what stands in front of each, where they
// end up and what answers there, in the shape GET /api/apps/{id}/inventory/surface-map returns.
// The staging box opens the same issue the Issues page lists. Other apps have no map yet.
// Uses: api/hooks-inventory (type), demo/fixtures (time, world). Used by: demo/routes.
import type { SurfaceMap } from '@/api/hooks-inventory'
import { ago } from './time'
import { DOMAIN, SERVER_HOST, SERVER_ID, SERVER_NAME, SHOP } from './world'

type Node = SurfaceMap['nodes'][number]
type Edge = SurfaceMap['edges'][number]

const STAGING_ISSUE = 1011
const ASSETS_TARGET = 'harbor-assets.cdn.example'

const node = (
  id: string,
  column: Node['column'],
  kind: string,
  title: string,
  more: Partial<Node> = {},
): Node => ({
  id,
  column,
  kind,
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

const name = (label: string, subtitle: string, tone: Node['tone'], more: Partial<Node> = {}) =>
  node(`name:${label}.${DOMAIN}`, 'names', 'name', label, { subtitle, tone, mono: true, ...more })

const detail = (id: string, title: string, note: string) => ({
  id: `server:${SERVER_ID}:${id}`,
  title,
  note,
  tone: '' as const,
  finding_id: null,
})

const SERVER = `place:server:${SERVER_ID}`
const CLOUDFLARE = 'place:hidden:cloudflare'
const VERCEL = 'place:hosting:Vercel'
const MISSING = `place:missing:${ASSETS_TARGET}`
const PROXY = 'front:proxy:Cloudflare:hidden:cloudflare'
const NO_FIREWALL = `front:none:No firewall:server:${SERVER_ID}`
const VERCEL_FIREWALL = 'front:platform:Vercel Firewall:hosting:Vercel'

const NODES: Node[] = [
  node('domain', 'domain', 'domain', DOMAIN, { subtitle: '9 names', mono: true }),
  name('staging', `Staging host is public: staging.${DOMAIN}`, 'warning', {
    finding_id: STAGING_ISSUE,
  }),
  name('assets', 'Points at nothing', 'warning'),
  name('shop', 'This app', 'ok'),
  name('www', 'Answers', 'ok'),
  name('api', 'Answers', 'ok'),
  name('admin', 'Answers', 'ok'),
  name('docs', 'Answers', 'ok'),
  node('fold:quiet', 'names', 'fold', '+ 2 names', {
    subtitle: 'Unused',
    tone: 'muted',
    details: [
      { id: 'fold:quiet:old', title: 'old', note: '', tone: '', finding_id: null },
      { id: 'fold:quiet:beta', title: 'beta', note: '', tone: '', finding_id: null },
    ],
  }),
  node(PROXY, 'front', 'proxy', 'Cloudflare', { subtitle: 'Proxied' }),
  node(NO_FIREWALL, 'front', 'none', 'No firewall', { subtitle: 'Hetzner: none set', slot: true }),
  node(VERCEL_FIREWALL, 'front', 'platform', 'Vercel Firewall', { subtitle: 'Always on' }),
  node(CLOUDFLARE, 'server', 'hidden', 'Behind Cloudflare', { subtitle: 'Origin not visible' }),
  node(SERVER, 'server', 'server', SERVER_NAME, {
    subtitle: SERVER_HOST,
    tone: 'warning',
    link: `/servers/${SERVER_ID}`,
    details: [
      detail('caddy', 'secflash-caddy-1', '80 open, 443 open'),
      detail('api', 'harbor-api-1', '8080 open'),
      detail('postgres', 'secflash-postgres-1', '5432 this box only'),
      detail('host', 'On the host', '22 open'),
    ],
  }),
  node(VERCEL, 'server', 'hosting', 'Vercel', { subtitle: 'Hosting platform' }),
  node(MISSING, 'server', 'missing', ASSETS_TARGET, {
    subtitle: "Doesn't exist",
    tone: 'warning',
    mono: true,
  }),
  node(`${CLOUDFLARE}:443`, 'answers', 'port', '443 HTTPS', {
    subtitle: 'Answered the probe',
    tone: 'ok',
    mono: true,
  }),
  node(`${SERVER}:22`, 'answers', 'port', '22 SSH', {
    subtitle: 'Open from outside',
    tone: 'ok',
    mono: true,
  }),
  node(`${SERVER}:443`, 'answers', 'port', '443 HTTPS', {
    subtitle: 'Answered the probe',
    tone: 'ok',
    mono: true,
  }),
  node(`${SERVER}:8080`, 'answers', 'port', '8080 HTTP', {
    subtitle: 'Open from outside',
    tone: 'ok',
    mono: true,
  }),
  node(`${VERCEL}:443`, 'answers', 'port', '443 HTTPS', {
    subtitle: 'Answered the probe',
    tone: 'ok',
    mono: true,
  }),
]

const edge = (source: string, target: string, more: Partial<Edge> = {}): Edge => ({
  id: `${source}>${target}`,
  source,
  target,
  tone: 'neutral',
  style: 'solid',
  ...more,
})

const host = (label: string) => `name:${label}.${DOMAIN}`

const EDGES: Edge[] = [
  ...['staging', 'assets', 'shop', 'www', 'api', 'admin', 'docs'].map((n) =>
    edge('domain', host(n)),
  ),
  edge('domain', 'fold:quiet'),
  edge(host('shop'), PROXY),
  edge(host('www'), PROXY),
  edge(PROXY, CLOUDFLARE),
  edge(host('staging'), NO_FIREWALL),
  edge(host('api'), NO_FIREWALL),
  edge(host('admin'), NO_FIREWALL),
  edge(NO_FIREWALL, SERVER),
  edge(host('docs'), VERCEL_FIREWALL),
  edge(VERCEL_FIREWALL, VERCEL),
  edge(host('assets'), MISSING, { tone: 'warning', style: 'dashed' }),
  edge(CLOUDFLARE, `${CLOUDFLARE}:443`),
  edge(SERVER, `${SERVER}:22`),
  edge(SERVER, `${SERVER}:443`),
  edge(SERVER, `${SERVER}:8080`),
  edge(VERCEL, `${VERCEL}:443`),
]

const part = (id: string, label: string, hours: number | null, note = '') => ({
  id,
  label,
  state: hours === null ? ('not_checked' as const) : ('read' as const),
  as_of: hours === null ? null : ago(hours),
  note,
})

const UNREAD: SurfaceMap = {
  checked: false,
  domain: '',
  as_of: null,
  nodes: [],
  edges: [],
  parts: ['Names', 'Where names point', 'Which names answer', 'Open ports'].map((label, i) =>
    part(`part${i}`, label, null),
  ),
  counts: { names: 0, places: 0, ports: 0, problems: 0 },
}

export function surfaceMapOf(id: number): SurfaceMap {
  if (id !== SHOP) return UNREAD
  return {
    checked: true,
    domain: DOMAIN,
    as_of: ago(20),
    nodes: NODES,
    edges: EDGES,
    parts: [
      part('names', 'Names', 20),
      part('dns', 'Where names point', 20),
      part('probe', 'Which names answer', 20),
      part('ports', 'Open ports', 20),
      part('front', 'Firewalls and proxies', 6),
      part('servers', 'Servers', 20),
    ],
    counts: { names: 9, places: 3, ports: 5, problems: 4 },
  }
}
