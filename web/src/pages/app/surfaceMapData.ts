// Turns the attack surface map the API returns into what ColumnMap draws: the five fixed columns,
// boxes with their dot's words, lines, the "only problems" filter, and what a click on a box or
// on a row inside it should do.
// Uses: api/hooks-inventory (types), components/maps (types, trace), Logo, lib/logos.
// Used by: SurfaceMap.
import { createElement } from 'react'
import type { SurfaceMap } from '@/api/hooks-inventory'
import { Logo } from '@/components/Logo'
import { logoFor } from '@/lib/logos'
import { pathsThrough } from '@/components/maps/trace'
import type { MapColumn, MapEdge, MapFilter, MapNode, MapTone } from '@/components/maps/types'

/** The columns whose boxes are companies (Cloudflare, Vercel, Hetzner): they get the logo. */
const HOSTED = new Set(['front', 'server'])
const hostLogo = (name: string) => createElement(Logo, { name, fill: true })

export const SURFACE_COLUMNS: MapColumn[] = [
  // Five columns are tight at 1280px, so the ones with short words give room to the rest.
  { id: 'domain', title: 'Domain', align: 'top', weight: 0.8 },
  { id: 'names', title: 'Names', weight: 1.1 },
  { id: 'front', title: 'Firewall or proxy', weight: 0.85 },
  { id: 'server', title: 'Server or host', weight: 1.15 },
  { id: 'answers', title: 'What answers', weight: 1.05 },
]

/** The words behind each dot colour: the legend's labels and what a screen reader hears. */
export const TONE_WORDS: Record<MapTone, string> = {
  critical: 'Critical',
  warning: 'Medium',
  info: 'Info',
  ok: 'Nothing found',
  muted: 'Not checked',
}

const PROBLEM = new Set(['critical', 'warning'])
const LINK = 'link:'
const FINDING = 'finding:'

const toneOf = (tone: string): MapTone | undefined => (tone ? (tone as MapTone) : undefined)

export function surfaceNodes(map: SurfaceMap): MapNode[] {
  return map.nodes.map((n) => {
    const tone = toneOf(n.tone)
    const details = n.details.map((d) => {
      const rowTone = toneOf(d.tone)
      return {
        id: d.finding_id === null ? d.id : `${FINDING}${d.finding_id}`,
        title: d.title,
        note: d.note || undefined,
        tone: rowTone,
        toneLabel: rowTone && TONE_WORDS[rowTone],
        selectable: d.finding_id !== null,
      }
    })
    if (n.link) details.push({ ...OPEN_PAGE, id: `${LINK}${n.link}` })
    return {
      id: n.id,
      column: n.column,
      title: n.title,
      // The domain's name count is already in the card's head; without it the whole domain fits
      // the box over two lines instead of being cut off.
      subtitle: n.column === 'domain' ? undefined : n.subtitle || undefined,
      note: n.note || undefined,
      logo: HOSTED.has(n.column) && logoFor(n.title) ? hostLogo(n.title) : undefined,
      tone,
      toneLabel: tone && TONE_WORDS[tone],
      mono: n.mono,
      variant: n.slot ? 'slot' : 'box',
      details: details.length > 0 ? details : undefined,
      selectable: n.finding_id !== null,
    }
  })
}

const OPEN_PAGE = {
  title: 'Open the server page',
  note: undefined,
  tone: undefined,
  toneLabel: undefined,
  selectable: true,
}

export function surfaceEdges(map: SurfaceMap): MapEdge[] {
  return map.edges.map((e) => ({
    id: e.id,
    from: e.source,
    to: e.target,
    tone: e.tone,
    style: e.style,
  }))
}

/** Ids of the boxes with a critical or medium problem. */
export function problemIds(map: SurfaceMap): string[] {
  return map.nodes.filter((n) => PROBLEM.has(n.tone)).map((n) => n.id)
}

/** Every problem with the whole path it sits on, from the domain to what answers. */
export function problemFilter(map: SurfaceMap, edges: MapEdge[]): MapFilter {
  return { nodes: pathsThrough(edges, problemIds(map)) }
}

/** What a click means: an issue to open, a page to go to, or nothing. */
export function clickTarget(
  map: SurfaceMap,
  id: string,
): { finding: number } | { to: string } | null {
  if (id.startsWith(LINK)) return { to: id.slice(LINK.length) }
  if (id.startsWith(FINDING)) return { finding: Number(id.slice(FINDING.length)) }
  const finding = map.nodes.find((n) => n.id === id)?.finding_id
  return finding == null ? null : { finding }
}
