// The words, icons and colours of the Data paths groups: each kind of dangerous call a path can
// reach (by the API's sink group) and each kind of data that comes in (by the API's entry kind),
// plus the helpers that cut the graph down to one group, number its issues worst first, and read
// the first sentence of a fix. Colours are tokens only: the --chart-* order for kinds of data.
// Uses: lucide-react, api/hooks-visuals (types), visuals/parts (RANK). Used by: visuals
// (DataPaths, PathGroup, PathShapes, FixList) and their tests.
import {
  Braces,
  CircleAlert,
  CreditCard,
  Database,
  ExternalLink,
  FileText,
  Globe,
  KeyRound,
  LayoutTemplate,
  Link,
  type LucideIcon,
  Monitor,
  Search,
  SquareTerminal,
  TextCursorInput,
  Upload,
  User,
} from 'lucide-react'
import type { DataPathsData, PathEdge } from '@/api/hooks-visuals'
import { RANK, type Sev } from './parts'

export const REACH: Record<string, { label: string; icon: LucideIcon }> = {
  sql: { label: 'Database query', icon: Database },
  shell: { label: 'Shell command', icon: SquareTerminal },
  path: { label: 'File path', icon: FileText },
  request: { label: 'Outside request', icon: Globe },
  redirect: { label: 'Redirect', icon: ExternalLink },
  page: { label: 'Page output', icon: Monitor },
  loading: { label: 'Code run or object loading', icon: Braces },
  template: { label: 'Template', icon: LayoutTemplate },
  other: { label: 'Other', icon: CircleAlert },
}

export const KIND_ORDER = [
  'signin',
  'personal',
  'payment',
  'files',
  'addresses',
  'search',
  'other',
] as const

export const KIND: Record<string, { label: string; icon: LucideIcon; color: string }> = {
  signin: { label: 'Sign-in data', icon: KeyRound, color: 'var(--chart-6)' },
  personal: { label: 'Personal data', icon: User, color: 'var(--chart-5)' },
  payment: { label: 'Payment data', icon: CreditCard, color: 'var(--chart-2)' },
  files: { label: 'Uploaded files', icon: Upload, color: 'var(--chart-3)' },
  addresses: { label: 'Addresses', icon: Link, color: 'var(--chart-4)' },
  search: { label: 'Search text', icon: Search, color: 'var(--chart-1)' },
  other: { label: 'Other input', icon: TextCursorInput, color: 'var(--muted)' },
}

export const kindOf = (kind: string) => KIND[kind] ?? KIND.other
export const reachOf = (group: string) => REACH[group] ?? REACH.other

/** A token colour at a faint strength, for an icon chip's fill. */
export const faint = (color: string, percent = 14) =>
  `color-mix(in srgb, ${color} ${percent}%, transparent)`

/** The worst severity among some paths. */
export function worstOf(edges: PathEdge[]): Sev {
  return edges.reduce<Sev>((w, e) => (RANK[e.severity] > RANK[w] ? e.severity : w), 'info')
}

/** The graph cut down to some of its paths: only the boxes those paths touch. */
export function subset(data: DataPathsData, edges: PathEdge[]): DataPathsData {
  const used = new Set(edges.flatMap((e) => [e.entry, e.middle, e.sink]))
  return {
    ...data,
    edges,
    entries: data.entries.filter((n) => used.has(n.id)),
    middles: data.middles.filter((n) => used.has(n.id)),
    sinks: data.sinks.filter((n) => used.has(n.id)),
  }
}

/** The issues of some paths, worst first (the paths come worst first), numbered from 1. */
export function numberIssues(edges: PathEdge[]): Map<number, number> {
  const out = new Map<number, number>()
  for (const e of edges) if (!out.has(e.finding_id)) out.set(e.finding_id, out.size + 1)
  return out
}

/** Count of issues per severity, for a group's header. */
export function severityCounts(edges: PathEdge[]): Record<Sev, number> {
  const seen = new Map(edges.map((e) => [e.finding_id, e.severity]))
  const out: Record<Sev, number> = { critical: 0, medium: 0, info: 0 }
  for (const s of seen.values()) out[s] += 1
  return out
}

/** The first sentence of a fix text. */
export function firstSentence(text: string): string {
  const t = text.trim()
  const m = /^(.+?[.!?])(\s|$)/s.exec(t)
  return (m ? m[1] : t).replace(/\s+/g, ' ')
}

export interface PathGroup {
  key: string
  label: string
  icon: LucideIcon
  color: string
  edges: PathEdge[]
}

/** The paths split by what they reach or by the kind of data, the worst group first. */
export function groupPaths(data: DataPathsData, by: 'reach' | 'kind'): PathGroup[] {
  const groups: PathGroup[] =
    by === 'reach'
      ? data.sinks.map((s) => ({
          key: s.group,
          label: reachOf(s.group).label,
          icon: reachOf(s.group).icon,
          color: '',
          edges: data.edges.filter((e) => e.sink === s.id),
        }))
      : KIND_ORDER.map((k) => {
          const ids = new Set(data.entries.filter((n) => n.kind === k).map((n) => n.id))
          return {
            key: k,
            label: KIND[k].label,
            icon: KIND[k].icon,
            color: KIND[k].color,
            edges: data.edges.filter((e) => ids.has(e.entry)),
          }
        })
  return groups
    .filter((g) => g.edges.length > 0)
    .map((g) => ({ ...g, color: g.color || `var(--${worstOf(g.edges)})` }))
    .sort((a, b) => RANK[worstOf(b.edges)] - RANK[worstOf(a.edges)])
}

/** By kind of data opens first only when most paths have a kind; else by what they reach. */
export function defaultSplit(data: DataPathsData): 'reach' | 'kind' {
  const kinds = new Map(data.entries.map((n) => [n.id, n.kind]))
  const known = data.edges.filter((e) => (kinds.get(e.entry) ?? 'other') !== 'other').length
  return data.edges.length > 0 && known * 2 > data.edges.length ? 'kind' : 'reach'
}
