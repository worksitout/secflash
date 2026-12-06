// The visitor data map's words and shapes, as pure functions: what each kind of data is called, how
// a flow is explained in one line, which flows a consent phase shows, and the boxes and lines the
// column map draws (Comes from, Sent by, Goes to). No React, so it is easy to test.
// Uses: api/hooks-inventory (types), components/maps/types. Used by: pages/app/DataMapView,
// DataMapDialog and their tests.
import type { DataMap, DataMapFlow } from '@/api/hooks-inventory'
import type { MapEdge, MapFilter, MapNode } from '@/components/maps/types'

export type Phase = DataMapFlow['phases'][number]
export type Destination = DataMap['destinations'][number]
export type Sender = DataMap['senders'][number]

export const PHASE_LABEL: Record<Phase, string> = {
  before: 'Before any choice',
  after_no: 'After no',
  after_yes: 'After yes',
}

export const PROOF_LABEL: Record<DataMapFlow['proof'], string> = {
  proven: 'Proven',
  seen: 'Seen',
}

const KIND: Record<string, string> = {
  ip: 'IP address',
  page_address: 'Page address',
  page_address_id: 'Page address with an ID in it',
  visitor_id: 'Visitor ID',
  own_cookie: 'Its own cookie',
  user_id: 'User ID',
  email: 'Email address',
  phone: 'Phone number',
  name: 'Name',
}

const FORM: Record<string, string> = {
  plain: 'as it is',
  url_encoded: 'URL-encoded',
  base64: 'Base64-encoded',
  sha256: 'as a SHA-256 hash',
  sha1: 'as a SHA-1 hash',
  md5: 'as an MD5 hash',
}

const PLACE: Record<string, string> = {
  address: "the request's address",
  referer: 'the Referer header',
  body: "the request's body",
}

/** The map's first column. */
export const SOURCES: Record<string, { title: string; subtitle: string }> = {
  page: { title: 'Every page', subtitle: 'page address, IP address' },
  visitor: { title: 'Visitor IDs', subtitle: 'IDs and cookies kept in the browser' },
  user: { title: 'Account details', subtitle: 'email, user ID, name' },
}

const CATEGORY: Record<string, string> = {
  ad: 'Advertising',
  analytics: 'Analytics',
  'tag-manager': 'Tag manager',
  'customer-success': 'Support chat',
  marketing: 'Marketing',
  social: 'Social',
  cdn: 'Files and fonts',
  content: 'Content',
  hosting: 'Hosting',
  utility: 'Utility',
  video: 'Video',
  'consent-provider': 'Consent tool',
}

export const kindLabel = (flow: DataMapFlow): string =>
  (KIND[flow.kind] ?? flow.kind) + (flow.hashed ? ', hashed' : '')

export const senderName = (sender: Sender): string => sender.name || 'Your own code'

export function senderDetail(sender: Sender): string {
  if (sender.via.length) return `loaded by ${sender.via[sender.via.length - 1]}`
  if (!sender.script) return 'the page itself'
  try {
    const url = new URL(sender.script)
    return sender.own ? url.pathname : url.host
  } catch {
    return sender.script
  }
}

export function destinationDetail(dest: Destination): string {
  if (dest.unknown) return 'Unknown company'
  return CATEGORY[dest.category] ?? (dest.company !== dest.name ? dest.company : '')
}

/** One plain line: how we know this kind of data goes there. */
export function flowNote(flow: DataMapFlow, dest: Destination): string {
  const where = flow.where[0] ?? ''
  if (flow.proof === 'proven') {
    const what = (KIND[flow.kind] ?? flow.kind).toLowerCase()
    return `The test account's ${what} was found ${FORM[flow.form] ?? 'hashed'} in ${PLACE[where] ?? 'the request'}.`
  }
  if (flow.kind === 'ip') return "Every request shows the visitor's IP address and browser."
  if (flow.kind === 'own_cookie')
    return `${dest.name} set a cookie of its own in the visitor's browser.`
  if (flow.kind === 'page_address_id')
    return 'The page address has an ID or an email in it and is sent as it is.'
  if (where.startsWith('cookie '))
    return `The value of your ${where.slice(7)} cookie is in the request.`
  if (where in PLACE) {
    const what = flow.kind === 'email' ? 'An email-shaped text' : "The page's address"
    return `${what} is in ${PLACE[where]}.`
  }
  return `Read from ${dest.name}'s own request format: the ${where} field.`
}

/** The phases that were measured: always the untouched visit, the others when a button was clicked. */
export function measuredPhases(map: DataMap): Phase[] {
  const out: Phase[] = ['before']
  if (map.consent?.said_no) out.push('after_no')
  if (map.consent?.said_yes) out.push('after_yes')
  return out
}

/** What the consent visits did, as one line. */
export function consentLine(map: DataMap): string {
  const c = map.consent
  if (!c || c.banner !== 'found') return 'No consent banner found.'
  const how =
    c.how === 'tool'
      ? `${c.tool} banner`
      : c.how === 'selector'
        ? 'Banner found with your selectors'
        : 'Banner found by its button words'
  if (c.said_no && c.said_yes) return `${how}: said no, then yes.`
  if (c.said_no) return `${how}: said no. No accept button found.`
  if (c.said_yes) return `${how}: said yes. No reject button found.`
  return `${how}, but its buttons could not be clicked.`
}

export const flowsIn = (map: DataMap, phase: Phase): DataMapFlow[] =>
  map.flows.filter((f) => f.phases.includes(phase))

export const sourceId = (source: string) => `source:${source}`

/** The ids of the three boxes a flow passes through. */
export const flowPath = (flow: DataMapFlow): [string, string, string] => [
  sourceId(flow.source),
  `sender:${flow.sender}`,
  `dest:${flow.destination}`,
]

export interface DataMapDrawing {
  nodes: MapNode[]
  edges: MapEdge[]
  /** Keeps only what needs a look at full strength. */
  needsLook: MapFilter
}

/** Boxes and lines for the flows of one phase. `logo` gives a box's logo tile content. */
export function drawDataMap(
  map: DataMap,
  flows: DataMapFlow[],
  logo: (id: string, name: string) => MapNode['logo'],
): DataMapDrawing {
  const flagged = new Set(flows.filter((f) => f.needs_look).flatMap(flowPath))
  const used = new Set(flows.flatMap(flowPath))
  const tone = (id: string): Pick<MapNode, 'tone' | 'toneLabel'> =>
    flagged.has(id) ? { tone: 'warning', toneLabel: 'Needs a look' } : {}
  const nodes: MapNode[] = [
    ...Object.entries(SOURCES).map(([id, s]) => ({
      id: sourceId(id),
      column: 'from',
      title: s.title,
      subtitle: s.subtitle,
      ...tone(sourceId(id)),
    })),
    ...map.senders.map((s) => ({
      id: `sender:${s.id}`,
      column: 'by',
      title: senderName(s),
      subtitle: senderDetail(s),
      mono: s.unknown,
      logo: s.own ? undefined : logo(s.id, s.name),
      ...tone(`sender:${s.id}`),
    })),
    ...map.destinations.map((d) => ({
      id: `dest:${d.id}`,
      column: 'to',
      title: d.name,
      subtitle: destinationDetail(d),
      note: d.country ?? undefined,
      mono: d.unknown,
      logo: logo(d.id, d.name),
      ...tone(`dest:${d.id}`),
    })),
  ].filter((n) => used.has(n.id))
  const edges = new Map<string, MapEdge>()
  for (const flow of flows) {
    const [from, by, to] = flowPath(flow)
    for (const [a, b] of [
      [from, by],
      [by, to],
    ]) {
      const id = `${a}>${b}`
      const edge = edges.get(id) ?? { id, from: a, to: b, style: 'solid' as const }
      if (flow.proof === 'proven') edge.style = 'thick'
      if (flow.needs_look) edge.tone = 'warning'
      edges.set(id, edge)
    }
  }
  const lines = [...edges.values()]
  return {
    nodes,
    edges: lines,
    needsLook: {
      nodes: flagged,
      edges: new Set(lines.filter((e) => e.tone === 'warning').map((e) => e.id)),
    },
  }
}

/** Every flow through one box, with the other two boxes named, for the pop-up. */
export function flowsThrough(map: DataMap, boxId: string): DataMapFlow[] {
  return map.flows.filter((f) => flowPath(f).includes(boxId))
}

/** "to Meta, sent by Meta Pixel": the two boxes of a flow that aren't the open one. */
export function otherEnds(map: DataMap, flow: DataMapFlow, boxId: string): string {
  const sender = map.senders.find((s) => s.id === flow.sender)
  const dest = map.destinations.find((d) => d.id === flow.destination)
  const by = sender ? senderName(sender) : flow.sender
  const to = dest?.name ?? flow.destination
  const from = SOURCES[flow.source]?.title.toLowerCase() ?? flow.source
  if (boxId.startsWith('source:')) return `to ${to}, sent by ${by}`
  if (boxId.startsWith('sender:')) return `from ${from} to ${to}`
  return `from ${from}, sent by ${by}`
}
