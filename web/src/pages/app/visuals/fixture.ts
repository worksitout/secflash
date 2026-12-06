// Small data for the Visuals tests: a data paths graph (two places data enters, one with a kind
// of data; two files it passes through, one passing a third file; two kinds of call; three paths
// of three issues), one folder level sized by files read, and open issue points.
// Uses: api/hooks-visuals (types). Used by: visuals tests (pathsLayout, meta, VisualsPage).
import type { CodeFoldersData, DataPathsData, OpenIssuePoints } from '@/api/hooks-visuals'

export const PATHS: DataPathsData = {
  has_code: true,
  scanned_at: '2026-11-18T10:00:00Z',
  total: 3,
  shown: 3,
  entries_total: 2,
  middles_total: 2,
  entries: [
    {
      id: 'e:api/search.py:10',
      file: 'api/search.py',
      line: 10,
      label: 'search.py:10',
      kind: 'search',
      issues: 2,
    },
    {
      id: 'e:api/orders.py:4',
      file: 'api/orders.py',
      line: 4,
      label: 'orders.py:4',
      kind: 'other',
      issues: 1,
    },
  ],
  middles: [
    {
      id: 'm:db/query.py',
      file: 'db/query.py',
      label: 'query.py',
      lines: [30],
      others: ['svc/cart.py', 'svc/money.py'],
      issues: 1,
    },
    {
      id: 'm:web/page.py',
      file: 'web/page.py',
      label: 'page.py',
      lines: [9, 20],
      others: [],
      issues: 2,
    },
  ],
  sinks: [
    { id: 's:sql', group: 'sql', label: 'Database query', issues: 1 },
    { id: 's:page', group: 'page', label: 'Page output', issues: 2 },
  ],
  edges: [
    {
      id: '1:1',
      finding_id: 1,
      severity: 'critical',
      title: 'SQL built from strings in db/query.py:41',
      entry: 'e:api/search.py:10',
      middle: 'm:db/query.py',
      sink: 's:sql',
      start: 'api/search.py:10',
      end: 'db/query.py:41',
      via: ['svc/cart.py', 'svc/money.py', 'db/query.py'],
    },
    {
      id: '2:1',
      finding_id: 2,
      severity: 'medium',
      title: 'HTML output not escaped in web/page.py:9',
      entry: 'e:api/search.py:10',
      middle: 'm:web/page.py',
      sink: 's:page',
      start: 'api/search.py:10',
      end: 'web/page.py:9',
      via: [],
    },
    {
      id: '3:1',
      finding_id: 3,
      severity: 'info',
      title: 'HTML output not escaped in web/page.py:20',
      entry: 'e:api/orders.py:4',
      middle: 'm:web/page.py',
      sink: 's:page',
      start: 'api/orders.py:4',
      end: 'web/page.py:20',
      via: [],
    },
  ],
}

const block = (over: Partial<CodeFoldersData['blocks'][number]>) => ({
  path: 'x',
  name: 'x/',
  kind: 'folder' as const,
  files: 1,
  issues: 0,
  critical: 0,
  medium: 0,
  info: 0,
  finding_ids: [] as number[],
  ...over,
})

export const FOLDERS: CodeFoldersData = {
  has_code: true,
  scanned_at: '2026-11-18T10:00:00Z',
  path: '',
  size_by: 'files',
  total: 5,
  blocks: [
    block({
      path: 'api',
      name: 'api/',
      files: 40,
      issues: 3,
      critical: 1,
      medium: 1,
      info: 1,
      finding_ids: [1, 2, 3],
    }),
    block({ path: 'web', name: 'web/', files: 30, issues: 2, medium: 2, finding_ids: [4, 5] }),
    block({ path: 'core', name: 'core/', files: 20 }),
    block({ path: '/', name: '4 other files', kind: 'rest', files: 4 }),
  ],
}

export const API_FOLDER: CodeFoldersData = {
  ...FOLDERS,
  path: 'api',
  total: 3,
  blocks: [
    block({
      path: 'api/routes',
      name: 'routes/',
      files: 25,
      issues: 2,
      critical: 1,
      medium: 1,
      finding_ids: [1, 2],
    }),
    block({
      path: 'api/main.py',
      name: 'main.py',
      kind: 'file',
      files: 1,
      issues: 1,
      info: 1,
      finding_ids: [3],
    }),
  ],
}

export const POINTS: OpenIssuePoints = {
  first_at: '2026-10-01T10:00:00Z',
  last_at: '2026-11-08T10:00:00Z',
  total: 2,
  points: [
    { scan_id: 1, at: '2026-11-01T10:00:00Z', critical: 2, medium: 3, info: 0 },
    { scan_id: 2, at: '2026-11-08T10:00:00Z', critical: 0, medium: 2, info: 4 },
  ],
}
