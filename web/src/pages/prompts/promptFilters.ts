// The Agent prompts page's selection, as pure functions: the filter groups that get a menu (Needs
// SecFlash and the tag groups with more than one value among the prompts), their plain names, which
// prompts a search, a group or pen-test stage and the picked filters leave (the pen-test chain
// shows as a whole when any step in view fits the filters), the count behind each menu option and
// each sidebar place, and the URL hash that holds the open prompt and the view
// (#<prompt id>?g=fix&t=web,api&q=cors).
// Uses: api/hooks-prompts (types). Used by: AgentPromptsPage, PromptFilterBar, PromptDialog, tests.
import type { AgentPrompt } from '@/api/hooks-prompts'

export type DimId = 'secflash' | 'target' | 'access' | 'features' | 'stack' | 'compliance' | 'push'

export const DIM_LABEL: Record<DimId, string> = {
  secflash: 'Needs SecFlash',
  target: 'Target',
  access: 'Access',
  features: 'Features',
  stack: 'Stack',
  compliance: 'Compliance',
  push: 'How hard to push',
}
const HASH_KEY: Record<DimId, string> = {
  secflash: 'n',
  target: 't',
  access: 'a',
  features: 'f',
  stack: 's',
  compliance: 'c',
  push: 'p',
}
const VALUE_LABEL: Record<DimId, Record<string, string>> = {
  secflash: { yes: 'Yes', no: 'No' },
  target: {
    web: 'Website or web app',
    api: 'API',
    mobile: 'Mobile app',
    server: 'Server',
    code: 'Codebase',
    cloud: 'Cloud account',
  },
  access: {
    none: 'Signed out',
    user1: 'One user account',
    user2: 'Two user accounts',
    admin: 'Admin account',
    source: 'Source code',
    serverlogin: 'Server login',
  },
  features: {
    signin: 'Sign-in',
    payments: 'Payments',
    uploads: 'File uploads',
    ugc: 'User posts',
    ai: 'AI features',
    webhooks: 'Webhooks',
    adminpanel: 'Admin panel',
    teams: 'Teams',
    publicapi: 'Public API',
    email: 'Sends email',
  },
  stack: {
    nextjs: 'Next.js',
    supabase: 'Supabase',
    firebase: 'Firebase',
    stripe: 'Stripe',
    express: 'Express / Nest',
    django: 'Django',
    rails: 'Rails',
    laravel: 'Laravel',
    spring: 'Spring',
    dotnet: '.NET',
    wordpress: 'WordPress',
    expo: 'Expo / React Native',
    flutter: 'Flutter',
    vercel: 'Vercel',
    netlify: 'Netlify',
    cloudflare: 'Cloudflare',
    docker: 'Docker',
  },
  compliance: { gdpr: 'GDPR', pci: 'PCI DSS', hipaa: 'HIPAA', coppa: 'COPPA' },
  push: { look: 'Look only', marker: 'Harmless marker', attack: 'Attack-style' },
}

/** The pen-test chain's steps show in the list as one entry with these words. */
export const CHAIN_TITLE = 'Pen-test chain'
export const CHAIN_JOB =
  'Eleven roles that run one agentic attack on your app, each handing over to the next; needs SecFlash'

export const isStep = (p: AgentPrompt) => p.group === 'pentest'

/** The pen-test stages under the chain in the page's sidebar; 4 holds the specialists 4a to 4f. */
export const STAGES: [id: string, label: string][] = [
  ['1', 'Scope'],
  ['2', 'Map'],
  ['3', 'Plan'],
  ['4', 'Test'],
  ['5', 'Verify'],
  ['6', 'Report'],
]

export interface Dim {
  id: DimId
  values: string[]
}

export type Picked = Record<DimId, string[]>

export interface View {
  q: string
  group: string // 'all' or a group id
  stage: string // '' or a stage id, only under the pen-test chain
  picked: Picked
  open: string // the open prompt's id, or ''
}

export function valueName(dim: DimId, value: string): string {
  return VALUE_LABEL[dim][value] ?? value.charAt(0).toUpperCase() + value.slice(1)
}

/** A prompt's values in one filter group: Needs SecFlash from its flag, the rest from its tags. */
export function valuesOf(p: AgentPrompt, dim: DimId): string[] {
  if (dim === 'secflash') return [p.needs_secflash ? 'yes' : 'no']
  const head = `${dim}:`
  return p.tags.filter((t) => t.startsWith(head)).map((t) => t.slice(head.length))
}

/** The filter groups that get a menu: known values first in their usual order, then any others. */
export function dimsOf(prompts: AgentPrompt[]): Dim[] {
  return (Object.keys(DIM_LABEL) as DimId[])
    .map((id) => {
      const seen = new Set(prompts.flatMap((p) => valuesOf(p, id)))
      const known = Object.keys(VALUE_LABEL[id]).filter((v) => seen.has(v))
      const rest = [...seen].filter((v) => !known.includes(v)).sort()
      return { id, values: [...known, ...rest] }
    })
    .filter((d) => d.values.length > 1)
}

export const blankPicked = (): Picked => ({
  secflash: [],
  target: [],
  access: [],
  features: [],
  stack: [],
  compliance: [],
  push: [],
})

export const blankView = (): View => ({
  q: '',
  group: 'all',
  stage: '',
  picked: blankPicked(),
  open: '',
})

export const anyPicked = (picked: Picked) => Object.values(picked).some((v) => v.length > 0)

const words = (q: string) => q.toLowerCase().split(/\s+/).filter(Boolean)

// Built once per prompt: the counts ask for it hundreds of times per redraw.
const HAY = new WeakMap<AgentPrompt, string>()
function haystack(p: AgentPrompt): string {
  let hay = HAY.get(p)
  if (hay === undefined) {
    const tags = p.tags.map((t) => {
      const [d, v] = t.split(':')
      return d in VALUE_LABEL ? valueName(d as DimId, v) : v
    })
    hay = [p.title, p.id, p.job, tags.join(' '), p.text].join(' ').toLowerCase()
    HAY.set(p, hay)
  }
  return hay
}

export function found(p: AgentPrompt, q: string): boolean {
  const ws = words(q)
  if (ws.length === 0) return true
  const hay = haystack(p)
  return ws.every((w) => hay.includes(w))
}

export const inPlace = (p: AgentPrompt, group: string, stage: string) =>
  (group === 'all' || p.group === group) && (!stage || (p.step ?? '').startsWith(stage))

/** Any picked value of a group fits; a prompt with no tag in that group fits any value. */
export function passes(p: AgentPrompt, picked: Picked, skip?: DimId): boolean {
  for (const [dim, values] of Object.entries(picked) as [DimId, string[]][]) {
    if (dim === skip || values.length === 0) continue
    const own = valuesOf(p, dim)
    if (own.length > 0 && !values.some((v) => own.includes(v))) return false
  }
  return true
}

/** The prompts a search and place leave that fit `fits`. The chain goes as a whole: every step the
 * search and place leave, when any of them fits. */
function select(
  prompts: AgentPrompt[],
  q: string,
  group: string,
  stage: string,
  fits: (p: AgentPrompt) => boolean,
): AgentPrompt[] {
  const here = (p: AgentPrompt) => found(p, q) && inPlace(p, group, stage)
  const chain = prompts.some((p) => isStep(p) && here(p) && fits(p))
  return prompts.filter((p) => here(p) && (isStep(p) ? chain : fits(p)))
}

export const visible = (prompts: AgentPrompt[], v: View) =>
  select(prompts, v.q, v.group, v.stage, (p) => passes(p, v.picked))

/** How many prompts the option would show, with the other menus' picks kept. */
export const optionCount = (prompts: AgentPrompt[], v: View, dim: DimId, value: string) =>
  select(
    prompts,
    v.q,
    v.group,
    v.stage,
    (p) => passes(p, v.picked, dim) && valuesOf(p, dim).includes(value),
  ).length

/** How many prompts a sidebar place would show with the search and filters as they are. */
export const placeCount = (prompts: AgentPrompt[], v: View, group: string, stage: string) =>
  select(prompts, v.q, group, stage, (p) => passes(p, v.picked)).length

/** The filtered groups the prompts (one, or the chain's steps) have no tag in: they show for any
 * value of those. */
export function anyNote(ps: AgentPrompt | AgentPrompt[], picked: Picked): string {
  const all = Array.isArray(ps) ? ps : [ps]
  const open = (Object.keys(picked) as DimId[]).filter(
    (d) => picked[d].length > 0 && all.every((p) => valuesOf(p, d).length === 0),
  )
  return open.length ? `Any ${open.map((d) => DIM_LABEL[d].toLowerCase()).join(', any ')}` : ''
}

/** The view from a hash: unknown prompts, groups, stages and values are dropped. */
export function readHash(
  hash: string,
  prompts: AgentPrompt[],
  groups: string[],
  dims: Dim[],
): View {
  const raw = hash.replace(/^#/, '')
  const qi = raw.indexOf('?')
  const plain = !raw.includes('=')
  const head = decodeURIComponent(qi < 0 ? (plain ? raw : '') : raw.slice(0, qi))
  const q = new URLSearchParams(qi < 0 ? (plain ? '' : raw) : raw.slice(qi + 1))
  const view = blankView()
  for (const d of dims)
    view.picked[d.id] = (q.get(HASH_KEY[d.id]) ?? '').split(',').filter((v) => d.values.includes(v))
  view.q = q.get('q') ?? ''
  const g = q.get('g') ?? ''
  view.group = groups.includes(g) ? g : 'all'
  const st = q.get('st') ?? ''
  view.stage = view.group === 'pentest' && STAGES.some(([id]) => id === st) ? st : ''
  view.open = prompts.some((p) => p.id === head) ? head : ''
  return view
}

/** The hash for a view; '' for the plain list. */
export function hashFor(v: View): string {
  const q = new URLSearchParams()
  if (v.group !== 'all') q.set('g', v.group)
  if (v.stage) q.set('st', v.stage)
  for (const [dim, values] of Object.entries(v.picked) as [DimId, string[]][])
    if (values.length) q.set(HASH_KEY[dim], values.join(','))
  if (v.q) q.set('q', v.q)
  const params = q.toString().replace(/%2C/g, ',')
  if (!v.open) return params ? `#${params}` : ''
  return `#${v.open}${params ? `?${params}` : ''}`
}
