// The demo's Visuals page: the data paths graph, what sits in a folder of the code and the open
// issues per report in a time frame, worked out from the demo's own open findings and reports the
// way app.services (visuals, visual_folders) do it (the middle is the file of the last step before
// the call; sinks by code category; the kind of data from the names the source reads, else its
// route, else the words of the source's path; an entry labelled with its route when it has one;
// blocks sized by the files the code scan read, here a made-up count per folder), so the page and
// the issue rows under it always agree. Code read is a made-up count per language.
// Uses: demo/fixtures (findings, apps), api/hooks-visuals (types). Used by: demo/routes.
import type {
  CodeFoldersData,
  CodeReadData,
  DataPathsResponse,
  FolderBlock,
  OpenIssuePoints,
  PathEdge,
} from '@/api/hooks-visuals'
import { appOut, trendsOf } from './apps'
import { allFindings } from './findings'

const RANK: Record<string, number> = { critical: 2, medium: 1, info: 0 }
const SINKS: [string, string, string[]][] = [
  ['sql', 'Database query', ['sql', 'nosql']],
  ['shell', 'Shell command', ['shell']],
  ['path', 'File path', ['path', 'archive']],
  ['request', 'Outside request', ['ssrf']],
  ['redirect', 'Redirect', ['redirect']],
  ['page', 'Page output', ['xss']],
  ['loading', 'Code run or object loading', ['exec']],
  ['template', 'Template', ['template']],
  ['other', 'Other', []],
]
const KINDS: [string, string[]][] = [
  ['signin', ['password', 'passwd', 'pwd', 'token', 'session', 'login', 'signin', 'auth', 'otp']],
  ['personal', ['email', 'phone', 'name', 'username', 'address', 'bio', 'profile']],
  ['payment', ['card', 'iban', 'payment', 'checkout', 'billing', 'pay']],
  ['files', ['file', 'files', 'upload', 'uploads', 'filename', 'attachment', 'path', 'filepath']],
  ['addresses', ['url', 'uri', 'link', 'redirect', 'next', 'callback', 'host', 'href', 'webhook']],
  ['search', ['q', 'query', 'search', 'term', 'keyword', 'keywords']],
]
/** Files the code scan read per folder, two levels down (made up, as the real scan keeps them). */
const FILE_COUNTS: Record<string, Record<string, number>> = {
  'harborgoods-example/shop': {
    '/': 9,
    src: 142,
    'src/app': 61,
    'src/lib': 38,
    'src/components': 34,
    'src/*': 9,
    scripts: 6,
    'scripts/*': 6,
    tests: 24,
    'tests/*': 24,
  },
}
const SCANNED_AT = new Date(Date.now() - 2 * 86_400_000).toISOString()

type Step = { kind: string; file: string; line: number; names?: string[]; route?: string }
type Item = { id: number; severity: string; file: string }
const base = (f: string) => f.split('/').pop() ?? f
const open = (appId: number) =>
  allFindings().filter((f) => f.app_id === appId && f.status === 'open' && f.severity in RANK)

// Files read per language, made up for the demo repo, with the tools that read each.
const LANGUAGES: Record<string, CodeReadData['languages']> = {
  'harborgoods-example/shop': [
    {
      lang: 'js',
      name: 'JavaScript/TypeScript',
      files: 214,
      share: 0,
      read_by: ['ESLint', 'Opengrep', 'SecFlash rules'],
    },
    {
      lang: 'python',
      name: 'Python',
      files: 38,
      share: 0,
      read_by: ['Bandit', 'Opengrep', 'SecFlash rules'],
    },
    { lang: 'sfc', name: 'Vue/Svelte', files: 12, share: 0, read_by: ['ESLint'] },
  ],
}

export function languagesOf(appId: number): CodeReadData {
  const rows = LANGUAGES[appOut(appId).repo ?? ''] ?? []
  const total = rows.reduce((n, r) => n + r.files, 0)
  const languages = rows.map((r) => ({ ...r, share: Math.round((1000 * r.files) / total) / 10 }))
  return { ...code(appId), total, languages }
}

function code(appId: number) {
  const app = appOut(appId)
  return { has_code: Boolean(app.repo), scanned_at: app.repo ? SCANNED_AT : null }
}

const wordsOf = (text: string) =>
  new Set(
    text
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .toLowerCase()
      .split(/[^a-z0-9]+/),
  )
const kindIn = (words: Set<string>) =>
  KINDS.find(([, names]) => names.some((n) => words.has(n)))?.[0]

/** The kind of data: from the names the source reads, else its route, else its file's path. */
function kindOf(file: string, names: string[], route: string): string {
  const stem = file.replace(/\.[^./]+$/, '')
  return (
    kindIn(wordsOf(names.join(' '))) ?? kindIn(wordsOf(route)) ?? kindIn(wordsOf(stem)) ?? 'other'
  )
}

type DemoEdge = PathEdge & { line: number; names: string[]; route: string }

export function pathsOf(appId: number, limit = 60): DataPathsResponse {
  const edges: DemoEdge[] = []
  for (const f of open(appId)) {
    const ev = f.evidence as { category?: string; flows?: { steps: Step[] }[] }
    if (!Array.isArray(ev?.flows)) continue
    const sink = (SINKS.find(([, , c]) => c.includes(ev.category ?? '')) ?? SINKS[8])[0]
    ev.flows.forEach((flow, i) => {
      const steps = flow.steps
      const src = steps.find((s) => s.kind === 'source') ?? steps[0]
      const end = [...steps].reverse().find((s) => s.kind === 'sink') ?? steps[steps.length - 1]
      const between = steps.filter((s) => s.kind === 'step')
      const middle = between.length ? between[between.length - 1].file : end.file
      const inMiddle = [...between].reverse().find((s) => s.file === middle)
      edges.push({
        id: `${f.id}:${i + 1}`,
        finding_id: f.id,
        severity: f.severity as PathEdge['severity'],
        title: f.title,
        entry: `e:${src.file}:${src.line}`,
        middle: `m:${middle}`,
        sink: `s:${sink}`,
        start: `${src.file}:${src.line}`,
        end: `${end.file}:${end.line}`,
        via: [...new Set(between.map((s) => s.file))],
        line: inMiddle ? inMiddle.line : end.line,
        names: src.kind === 'source' ? (src.names ?? []) : [],
        route: src.kind === 'source' ? (src.route ?? '') : '',
      })
    })
  }
  edges.sort((a, b) => RANK[b.severity] - RANK[a.severity] || a.finding_id - b.finding_id)
  const shown = edges.slice(0, limit)
  const issues = (id: string, side: 'entry' | 'middle' | 'sink') =>
    new Set(shown.filter((e) => e[side] === id).map((e) => e.finding_id)).size
  const ids = (side: 'entry' | 'middle' | 'sink') => [...new Set(shown.map((e) => e[side]))].sort()
  return {
    ...code(appId),
    total: edges.length,
    shown: shown.length,
    entries_total: new Set(edges.map((e) => e.entry)).size,
    middles_total: new Set(edges.map((e) => e.middle)).size,
    entries: ids('entry').map((id) => {
      const [, file, line] = /^e:(.*):(\d+)$/.exec(id) as RegExpExecArray
      const mine = shown.filter((e) => e.entry === id)
      const names = [...new Set(mine.flatMap((e) => e.names))].slice(0, 3)
      const route = mine.find((e) => e.route)?.route ?? ''
      return {
        id,
        file,
        line: Number(line),
        label: route || `${base(file)}:${line}`,
        kind: kindOf(file, names, route),
        names,
        route: route || null,
        issues: issues(id, 'entry'),
      }
    }),
    middles: ids('middle').map((id) => {
      const mine = shown.filter((e) => e.middle === id)
      const starts = new Set(mine.map((e) => e.start.replace(/:\d+$/, '')))
      const others = new Set(mine.flatMap((e) => e.via))
      others.delete(id.slice(2))
      for (const s of starts) others.delete(s)
      return {
        id,
        file: id.slice(2),
        label: base(id.slice(2)),
        lines: [...new Set(mine.map((e) => e.line))].sort((a, b) => a - b),
        others: [...others].sort(),
        issues: issues(id, 'middle'),
      }
    }),
    sinks: SINKS.filter(([key]) => shown.some((e) => e.sink === `s:${key}`)).map(
      ([key, label]) => ({ id: `s:${key}`, group: key, label, issues: issues(`s:${key}`, 'sink') }),
    ),
    edges: shown.map(({ line: _line, names: _names, route: _route, ...e }) => e),
  }
}

function block(
  path: string,
  name: string,
  kind: FolderBlock['kind'],
  items: Item[],
  files: number | null,
): FolderBlock {
  const sorted = [...items].sort((a, b) => RANK[b.severity] - RANK[a.severity] || a.id - b.id)
  const count = (s: string) => items.filter((i) => i.severity === s).length
  return {
    path,
    name,
    kind,
    files,
    issues: items.length,
    critical: count('critical'),
    medium: count('medium'),
    info: count('info'),
    finding_ids: sorted.slice(0, 200).map((i) => i.id),
  }
}

function levelCounts(counts: Record<string, number> | undefined, path: string) {
  if (!counts) return null
  if (path === '') {
    const out = Object.fromEntries(Object.entries(counts).filter(([k]) => !k.includes('/')))
    if (counts['/'] !== undefined) out['*'] = counts['/']
    return out
  }
  if (path.includes('/') || counts[path] === undefined) return null
  return Object.fromEntries(
    Object.entries(counts)
      .filter(([k]) => k.startsWith(`${path}/`))
      .map(([k, v]) => [k.slice(path.length + 1), v]),
  )
}

export function foldersOf(appId: number, asked = ''): CodeFoldersData {
  const path = asked.replace(/^\/+|\/+$/g, '')
  const prefix = path ? `${path}/` : ''
  const folders = new Map<string, Item[]>()
  const files = new Map<string, Item[]>()
  for (const f of open(appId)) {
    const raw = (f.evidence as { file?: unknown })?.file
    const file = typeof raw === 'string' ? raw.replace(/^\/+|\/+$/g, '') : ''
    if (!file || !file.startsWith(prefix)) continue
    const rest = file.slice(prefix.length)
    const head = rest.split('/')[0]
    const into = rest.includes('/') ? folders : files
    into.set(head, [...(into.get(head) ?? []), { id: f.id, severity: f.severity, file }])
  }
  const known = levelCounts(FILE_COUNTS[appOut(appId).repo ?? ''], path)
  const names = new Set([...folders.keys(), ...Object.keys(known ?? {}).filter((k) => k !== '*')])
  const blocks: FolderBlock[] = [...names].sort().map((name) => {
    const items = folders.get(name) ?? []
    const seen = new Set(items.map((i) => i.file)).size
    const size = known ? Math.max(known[name] ?? 0, seen) : null
    return block(prefix + name, `${name}/`, 'folder', items, size)
  })
  for (const [name, items] of [...files].sort())
    blocks.push(block(prefix + name, name, 'file', items, known ? 1 : null))
  const others = known ? (known['*'] ?? 0) - files.size : 0
  if (others > 0)
    blocks.push(
      block(
        path ? `${path}/*` : '/',
        `${others} other file${others === 1 ? '' : 's'}`,
        'rest',
        [],
        others,
      ),
    )
  const size = (b: FolderBlock) => b.files ?? b.issues
  blocks.sort((a, b) => size(b) - size(a) || a.path.localeCompare(b.path))
  return {
    ...code(appId),
    path,
    size_by: known ? 'files' : 'issues',
    total: blocks.reduce((n, b) => n + b.issues, 0),
    blocks,
  }
}

export function openIssuesOf(
  appId: number,
  since: string | null,
  until: string | null,
): OpenIssuePoints {
  const every = trendsOf(appId, 365).open_issues
  const start = since ? `${since}T00:00:00` : ''
  const end = until ? `${until}T23:59:59.999` : ''
  const inside = every.filter(
    (p) =>
      (!start || p.at >= new Date(start).toISOString()) &&
      (!end || p.at <= new Date(end).toISOString()),
  )
  return {
    first_at: every[0]?.at ?? null,
    last_at: every[every.length - 1]?.at ?? null,
    total: inside.length,
    points: inside.slice(-200),
  }
}
