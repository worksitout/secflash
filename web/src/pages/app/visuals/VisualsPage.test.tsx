// Tests for the Visuals page: the pick row and the map links; Data paths split by kind of data or
// by what it reaches, lines in severity colours with a numbered mark that opens the issue, what to
// fix beside the drawing, focus on a picked line and back with a click on the background, the
// "+2 files" note, the remembered direction, All in one on the zoomable canvas, the empty states;
// Code by folder with its panel, link to Issues and drill-down trail; the open issues chart with
// its time frame, dates and table; Code read with its bar, table and empty states.
// Uses: vitest, @testing-library/react, VisualsPage (API hooks, IssueRow, MapIssueSheet and the app
// mocked). Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type {
  CodeFoldersData,
  CodeReadData,
  DataPathsData,
  OpenIssuePoints,
} from '@/api/hooks-visuals'
import { API_FOLDER, FOLDERS, PATHS, POINTS } from './fixture'
import VisualsPage from './VisualsPage'

const state = vi.hoisted(() => ({
  paths: null as DataPathsData | null,
  folders: {} as Record<string, CodeFoldersData>,
  points: null as OpenIssuePoints | null,
  languages: null as CodeReadData | null,
  asked: [] as (string | null)[][],
}))

vi.mock('../AppLayout', () => ({
  useAppContext: () => ({ id: 1, name: 'Shop', url: 'https://shop.test', host: 'shop.test' }),
}))
vi.mock('@/api/hooks-visuals', () => ({
  useDataPaths: () => ({ data: state.paths, isLoading: false }),
  useCodeFolders: (_: number, path: string) => ({ data: state.folders[path], isLoading: false }),
  useOpenIssuePoints: (_: number, since: string | null, until: string | null) => {
    state.asked.push([since, until])
    return { data: state.points, isLoading: false }
  },
  useCodeRead: () => ({ data: state.languages, isLoading: false }),
}))
vi.mock('@/api/hooks', () => ({
  useIssues: (f: { ids?: number[] }) => ({
    data: {
      items: (f.ids ?? []).map((id) => ({
        id,
        title: `Issue ${id}`,
        fix: `Fix number ${id} first. Then the rest.`,
      })),
      total: 0,
    },
    isLoading: false,
  }),
}))
vi.mock('@/components/IssueRow', () => ({
  IssueRow: ({ issue }: { issue: { title: string } }) => <div data-testid="row">{issue.title}</div>,
}))
vi.mock('../MapIssueSheet', () => ({
  MapIssueSheet: ({ findingId }: { findingId: number }) => (
    <div role="dialog">Issue panel {findingId}</div>
  ),
}))

const LANGUAGES: CodeReadData = {
  has_code: true,
  scanned_at: '2026-11-20T10:00:00Z',
  total: 100,
  languages: [
    {
      lang: 'js',
      name: 'JavaScript/TypeScript',
      files: 75,
      share: 75,
      read_by: ['ESLint', 'Opengrep'],
    },
    { lang: 'python', name: 'Python', files: 25, share: 25, read_by: ['Bandit'] },
  ],
}

const page = (path = '/apps/1/visuals') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <VisualsPage />
    </MemoryRouter>,
  )

const card = (key: string) => document.querySelector(`[data-path-group="${key}"]`) as HTMLElement
const fixes = (el: HTMLElement) =>
  within(within(el).getByRole('list', { name: 'What to fix' }))
    .getAllByRole('listitem')
    .map((li) => li.textContent)

beforeEach(() => {
  state.paths = PATHS
  state.folders = { '': FOLDERS, api: API_FOLDER }
  state.points = POINTS
  state.languages = LANGUAGES
  state.asked = []
  localStorage.clear()
})

describe('VisualsPage', () => {
  it('picks a visual with a row of buttons and links to the two maps', () => {
    page()
    const row = screen.getByRole('group', { name: 'Visual' })
    expect(
      within(row)
        .getAllByRole('button')
        .map((b) => b.textContent),
    ).toEqual(['Data paths', 'Code by folder', 'Open issues over time', 'Code read'])
    expect(screen.getByRole('link', { name: 'Surface map' })).toHaveAttribute(
      'href',
      '/apps/1/inventory?tab=domains&view=map',
    )
    expect(screen.getByRole('link', { name: 'Data map' })).toBeTruthy()
    expect(screen.queryByText(/Keys found|Tilted/)).toBeNull()
  })
})

describe('Data paths', () => {
  it('opens by kind of data when most paths have one, and splits by what they reach', async () => {
    page()
    expect(screen.getByRole('button', { name: 'By kind of data' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    expect(card('search')).toHaveTextContent('Search text')
    expect(card('other')).toHaveTextContent('Other input')
    await userEvent.click(screen.getByRole('button', { name: 'By what it reaches' }))
    expect(card('sql')).toHaveTextContent('Database query')
    expect(card('sql')).toHaveTextContent('1 critical')
    expect(card('page')).toHaveTextContent('1 medium')
    expect(card('page')).toHaveTextContent('1 info')
  })

  it('keeps what to fix closed until something is clicked', () => {
    page()
    expect(screen.queryByRole('list', { name: 'What to fix' })).toBeNull()
    expect(screen.queryByRole('complementary')).toBeNull()
  })

  it('colours each line by its issue and marks it with the issue’s number', () => {
    page()
    const sql = document.querySelector('[data-path-line="1:1"]') as SVGPathElement
    expect(sql.style.stroke).toBe('var(--critical)')
    const info = document.querySelector('[data-path-line="3:1"]') as SVGPathElement
    expect(info.style.stroke).toBe('var(--info)')
    // Each card numbers its own issues from 1.
    expect(within(card('search')).getAllByRole('button', { name: /^Issue \d:/ })).toHaveLength(2)
    expect(within(card('other')).getByRole('button', { name: /^Issue 1: HTML/ })).toBeTruthy()
  })

  it('opens what to fix at the issue of a clicked mark, and closes it again', async () => {
    page()
    const search = card('search')
    const mark = within(search).getByRole('button', { name: /^Issue 2:/ })
    await userEvent.click(mark)
    const panel = within(search).getByRole('complementary', { name: 'What to fix' })
    // The card's issues, the clicked one marked; the number, title, severity, place and fix.
    expect(fixes(search)).toEqual([
      '11. SQL built from strings in db/query.py:41Critical · db/query.py:41Fix number 1 first.',
      '22. HTML output not escaped in web/page.py:9Medium · web/page.py:9Fix number 2 first.',
    ])
    const marked = () =>
      within(panel)
        .getAllByRole('listitem')
        .find((li) => li.ariaCurrent)
    expect(marked()).toHaveTextContent('HTML output not escaped')
    // Another mark moves the mark in the list.
    await userEvent.click(within(search).getByRole('button', { name: /^Issue 1:/ }))
    expect(marked()).toHaveTextContent('SQL built from strings')
    // Close gives the focus back to what opened it.
    await userEvent.click(within(panel).getByRole('button', { name: 'Close' }))
    expect(within(search).queryByRole('complementary')).toBeNull()
    expect(within(search).getByRole('button', { name: /^Issue 1:/ })).toHaveFocus()
  })

  it('closes with Escape, and opens from a line or a Reaches block too', async () => {
    page()
    const search = card('search')
    within(search)
      .getByRole('button', { name: /^Issue 1:/ })
      .focus()
    await userEvent.keyboard('{Enter}')
    expect(within(search).getByRole('complementary')).toBeTruthy()
    await userEvent.keyboard('{Escape}')
    expect(within(search).queryByRole('complementary')).toBeNull()
    expect(within(search).getByRole('button', { name: /^Issue 1:/ })).toHaveFocus()
    await userEvent.click(within(search).getByRole('button', { name: /^Reaches: Page output/ }))
    const marked = within(search)
      .getAllByRole('listitem')
      .find((li) => li.ariaCurrent)
    expect(marked).toHaveTextContent('HTML output not escaped')
  })

  it('opens the issue from what to fix', async () => {
    page()
    const other = card('other')
    await userEvent.click(within(other).getByRole('button', { name: /^Issue 1:/ }))
    const list = within(other).getByRole('list', { name: 'What to fix' })
    await userEvent.click(within(list).getByRole('button'))
    expect(screen.getByRole('dialog')).toHaveTextContent('Issue panel 3')
  })

  it('focuses on a picked line and lets a click on the background clear it', async () => {
    page()
    const search = card('search')
    const line = within(search).getByRole('button', { name: /^SQL built from strings/ })
    fireEvent.mouseEnter(line)
    fireEvent.mouseMove(line, { clientX: 10, clientY: 10 })
    expect(screen.getByRole('tooltip')).toHaveTextContent('api/search.py:10 → db/query.py:41')
    fireEvent.mouseLeave(line)
    await userEvent.click(line)
    expect(search.querySelector('[data-path-line="2:1"]')).toHaveAttribute('data-dimmed', 'true')
    expect(within(search).getByRole('complementary', { name: 'What to fix' })).toBeTruthy()
    await userEvent.click(search.querySelector('[data-paths-background]') as Element)
    expect(search.querySelector('[data-path-line="2:1"]')).not.toHaveAttribute('data-dimmed')
  })

  it('names the other files a path passes through', () => {
    page()
    const more = document.querySelector('[data-more-files]') as Element
    expect(more).toHaveTextContent('+2 files')
    expect(more.querySelector('title')).toHaveTextContent(
      'Also passes through: svc/cart.py, svc/money.py',
    )
  })

  it('remembers the direction', async () => {
    page()
    expect(screen.getAllByRole('button', { name: /Left to right|Top to bottom/ })).toHaveLength(2)
    await userEvent.click(screen.getByRole('button', { name: 'Top to bottom' }))
    expect(localStorage.getItem('secflash.visuals.paths')).toBe('tb')
  })

  it('puts every path on a canvas that zooms, with what to fix opening beside it', async () => {
    page()
    await userEvent.click(screen.getByRole('button', { name: 'All in one' }))
    const canvas = screen.getByRole('group', { name: 'Data paths: every path, canvas' })
    expect(within(canvas).getByText('100%')).toBeTruthy()
    await userEvent.click(within(canvas).getByRole('button', { name: 'Zoom in' }))
    expect(within(canvas).getByText('125%')).toBeTruthy()
    canvas.focus()
    await userEvent.keyboard('-')
    expect(within(canvas).getByText('100%')).toBeTruthy()
    expect(screen.getByText('2 entry points, 2 files')).toBeTruthy()
    expect(screen.queryByRole('list', { name: 'What to fix' })).toBeNull()
    await userEvent.click(within(canvas).getByRole('button', { name: /^Issue 3:/ }))
    const list = screen.getByRole('list', { name: 'What to fix' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(3)
  })

  it('says when there is no repo, no scan or no path', () => {
    state.paths = { ...PATHS, has_code: false }
    const { unmount } = page()
    expect(screen.getByRole('link', { name: 'Link a repo in App settings' })).toHaveAttribute(
      'href',
      '/apps/1/settings',
    )
    unmount()
    state.paths = { ...PATHS, total: 0, shown: 0, entries: [], middles: [], sinks: [], edges: [] }
    page()
    expect(screen.getByText('No data paths in the newest code scan')).toBeTruthy()
  })
})

describe('Code by folder', () => {
  const rows = () =>
    within(screen.getByRole('complementary'))
      .getAllByTestId('row')
      .map((r) => r.textContent)

  it('opens a block’s issues at the right on a click, with a link to Issues', async () => {
    page('/apps/1/visuals?v=folders')
    expect(screen.queryByRole('complementary')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'web: 2 medium' }))
    expect(screen.getByRole('complementary', { name: 'Issues in this folder' })).toBeTruthy()
    expect(rows()).toEqual(['Issue 4', 'Issue 5'])
    expect(
      within(screen.getByRole('complementary')).getByRole('link', { name: 'Open these in Issues' }),
    ).toHaveAttribute('href', '/issues?app=1&from=app&q=web')
    await userEvent.click(screen.getByRole('button', { name: 'api: 1 critical, 1 medium, 1 info' }))
    expect(rows()).toEqual(['Issue 1', 'Issue 2', 'Issue 3'])
    expect(screen.getByRole('button', { name: 'core: No open issues' })).toBeTruthy()
    expect(screen.getByText('Block size: files read')).toBeTruthy()
  })

  it('closes the panel by Close or Escape and gives the focus back', async () => {
    page('/apps/1/visuals?v=folders')
    const web = screen.getByRole('button', { name: 'web: 2 medium' })
    await userEvent.click(web)
    await userEvent.click(screen.getByRole('button', { name: 'Close' }))
    expect(screen.queryByRole('complementary')).toBeNull()
    expect(web).toHaveFocus()
    await userEvent.keyboard('{Enter}')
    expect(screen.getByRole('complementary')).toBeTruthy()
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('complementary')).toBeNull()
    expect(web).toHaveFocus()
  })

  it('opens a folder by its name and leads back with the trail', async () => {
    page('/apps/1/visuals?v=folders')
    await userEvent.click(screen.getByRole('link', { name: 'Open api' }))
    const trail = screen.getByRole('navigation', { name: 'Folder' })
    expect(trail).toHaveTextContent('All code / api')
    expect(screen.getByRole('button', { name: 'api/routes: 1 critical, 1 medium' })).toBeTruthy()
    await userEvent.click(within(trail).getByRole('button', { name: 'All code' }))
    expect(screen.getByRole('navigation', { name: 'Folder' })).toHaveTextContent('All code')
    expect(screen.getByRole('button', { name: 'web: 2 medium' })).toBeTruthy()
  })
})

describe('Open issues over time', () => {
  it('draws the reports of the time frame and says how many', async () => {
    page('/apps/1/visuals?v=issues')
    expect(screen.getByRole('combobox', { name: 'Time frame' })).toHaveTextContent('Last 90 days')
    expect(document.querySelectorAll('[data-bar]')).toHaveLength(4)
    expect(screen.getByText(/^2 reports between /)).toBeTruthy()
    const bar = document.querySelector('[data-bar="2-info"]') as Element
    fireEvent.mouseMove(bar, { clientX: 5, clientY: 5 })
    expect(screen.getByRole('tooltip')).toHaveTextContent('4 Info')
    await userEvent.click(screen.getByRole('button', { name: 'Show as table' }))
    expect(screen.getAllByRole('row')).toHaveLength(3)
  })

  it('turns to Custom when a date is changed', () => {
    page('/apps/1/visuals?v=issues')
    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-10-15' } })
    expect(screen.getByRole('combobox', { name: 'Time frame' })).toHaveTextContent('Custom')
    expect(state.asked.at(-1)?.[0]).toBe('2026-10-15')
  })

  it('says when no report has counted its issues', () => {
    state.points = { first_at: null, last_at: null, total: 0, points: [] }
    page('/apps/1/visuals?v=issues')
    expect(screen.getByText('No report has counted its open issues yet')).toBeTruthy()
  })
})

describe('Code read', () => {
  it('splits one bar by language and lists each with its share, files and tools', () => {
    page('/apps/1/visuals?v=languages')
    expect(screen.getByRole('img', { name: 'JavaScript/TypeScript 75%, Python 25%' })).toBeTruthy()
    const rows = screen.getAllByRole('row').map((r) => r.textContent)
    expect(rows).toEqual([
      'LanguageShare of the filesFilesRead by',
      'JavaScript/TypeScript75%75ESLint, Opengrep',
      'Python25%25Bandit',
    ])
  })

  it('says when there is no repo or nothing read yet', () => {
    state.languages = { has_code: false, scanned_at: null, total: 0, languages: [] }
    const first = page('/apps/1/visuals?v=languages')
    expect(screen.getByRole('link', { name: 'Link a repo in App settings' })).toBeTruthy()
    first.unmount()
    state.languages = { has_code: true, scanned_at: null, total: 0, languages: [] }
    page('/apps/1/visuals?v=languages')
    expect(screen.getByText('No files read yet')).toBeTruthy()
  })
})
