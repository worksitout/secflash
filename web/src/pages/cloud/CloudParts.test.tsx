// Tests for the Cloud page's parts read by the code scan and the servers summary, each opened from
// the page's second sidebar (CloudSections): a group with nothing is one entry and one line; each
// Repo setup part says its state on its entry and its heading, when it was read and what couldn't
// be checked, lists its issues as rows that open the issue panel and, for hosting config, the
// files with the security headers they set; the two Containers parts count apart; a base image row
// opens its packages worst first, names a newer tag with fewer holes when one was read, and one
// that wasn't read says why and doesn't open; Servers is one entry with a summary row per server
// that links to the server's page and guesses nothing about what its audit couldn't see.
// Uses: vitest, @testing-library/react, CloudSections, overviewFixture. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { BaseImage, CloudOverview, ImagePackage, SetupPart } from '@/api/hooks-cloud'
import type { Finding } from '@/api/types'
import { CloudSections } from './CloudSections'
import { overviewOf } from './overviewFixture'

vi.mock('@/api/hooks-cloud', () => ({ useRepoScans: () => ({ isLoading: false, data: [] }) }))
vi.mock('@/api/hooks-team', () => ({
  usePeople: () => ({ data: [] }),
  useAssign: () => ({ mutate: vi.fn(), isPending: false }),
}))

const READ = '2026-11-10T09:00:00Z'

/** The Cloud page's parts with these groups, one part open (?part=). */
const open = (part: string, over: Partial<CloudOverview>, showApp = false) =>
  render(
    <MemoryRouter initialEntries={[`/cloud?part=${part}`]}>
      <CloudSections overview={overviewOf([], over)} providers={[]} showApp={showApp} />
    </MemoryRouter>,
  )

const entry = (name: RegExp) =>
  within(screen.getByRole('navigation', { name: 'Cloud' })).getByRole('button', { name })

const issue = (id: number, over: Partial<Finding> = {}) =>
  ({
    id,
    app_id: 1,
    app_name: 'Shop',
    code: 'SF-CLD-802',
    check_id: 'code.hosting.secret',
    title: `Issue ${id}`,
    location: 'me/shop/vercel.json#secret',
    severity: 'medium',
    status: 'open',
    source: 'code_scan',
    manual_fixed: false,
    evidence: {},
    summary: 'A key is written in the file.',
    fix: 'Revoke the key.',
    first_seen: READ,
    ...over,
  }) as unknown as Finding

const part = (over: Partial<SetupPart>): SetupPart => ({
  id: 'workflows',
  name: 'CI workflows',
  state: 'clear',
  to_fix: 0,
  read_at: READ,
  note: '',
  unchecked: [],
  issues: [],
  files: [],
  ...over,
})

const setup = (over: Partial<CloudOverview['setup_files']>): CloudOverview['setup_files'] => ({
  state: 'clear',
  to_fix: 0,
  read_at: READ,
  note: '',
  unchecked: [],
  parts: [],
  ...over,
})

const HOSTING_FILES: SetupPart['files'] = [
  { app_id: 1, app_name: 'Shop', file: 'vercel.json', host: 'Vercel', headers: ['X-Frame-Options', 'Referrer-Policy'], crons: [] }, // prettier-ignore
  { app_id: 1, app_name: 'Shop', file: 'netlify.toml', host: 'Netlify', headers: [], crons: [] },
  { app_id: 1, app_name: 'Shop', file: 'fly.toml', host: 'Fly.io', headers: null, crons: [] },
]

describe('Repo setup', () => {
  it('is one entry and one line when no app has a repo', () => {
    const note = 'No app has a repo connected.'
    open('setup', { setup_files: setup({ state: 'nothing', read_at: null, note }) })
    expect(entry(/^Setup files/)).toHaveAttribute('aria-current', 'page')
    expect(screen.queryByRole('button', { name: /^CI workflows/ })).toBeNull()
    const part = screen.getByRole('region', { name: 'Setup files in the repo' })
    expect(part).toHaveTextContent(/^Setup files in the repoNo app has a repo connected\.$/)
  })

  it('gives each part an entry with its state, and opens it with its issues and files', () => {
    const parts = [
      part({ state: 'issues', to_fix: 1, issues: [issue(1), issue(2, { severity: 'info' })] }),
      part({ id: 'hosting', name: 'Hosting config', files: HOSTING_FILES }),
      part({
        id: 'infrastructure',
        name: 'Infrastructure files',
        state: 'nothing',
        note: 'Nothing found in Terraform, CloudFormation, Helm or Kubernetes files.',
      }),
    ]
    open('workflows', { setup_files: setup({ state: 'issues', to_fix: 1, parts }) })
    expect(entry(/^CI workflows/)).toHaveAccessibleName('CI workflows 1 to fix')
    expect(entry(/^Hosting config/)).toHaveAccessibleName('Hosting config Nothing to fix')
    expect(entry(/^Infrastructure files/)).toHaveAccessibleName('Infrastructure files')
    // The two parts about what the repos hold follow, with no state of their own.
    expect(entry(/^What the repos use/)).toBeInTheDocument()
    expect(entry(/^Not found/)).toBeInTheDocument()

    const workflows = within(screen.getByRole('region', { name: 'CI workflows' }))
    expect(workflows.getByText('1 to fix')).toBeInTheDocument()
    expect(workflows.getByText(/^Read /)).toBeInTheDocument()
    expect(workflows.getByRole('button', { name: /^Issue 1/ })).toBeInTheDocument()
    // A row opens the issue panel, as in every other list.
    fireEvent.click(workflows.getByRole('button', { name: /^Issue 2/ }))
    expect(within(screen.getByRole('dialog')).getByText('Revoke the key.')).toBeInTheDocument()
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' })

    fireEvent.click(entry(/^Hosting config/))
    expect(screen.queryByRole('region', { name: 'CI workflows' })).toBeNull()
    const hosting = within(screen.getByRole('region', { name: 'Hosting config' }))
    expect(hosting.getByText('3 files')).toBeInTheDocument()
    expect(hosting.getByText('Nothing to fix')).toBeInTheDocument()
    const files = hosting.getAllByRole('listitem')
    expect(files[0]).toHaveTextContent('vercel.jsonSets X-Frame-Options, Referrer-Policy')
    expect(files[1]).toHaveTextContent('netlify.tomlSets no security headers')
    // A file that can't set headers says nothing about them.
    expect(files[2]).toHaveTextContent(/^fly\.toml$/)

    // A part with nothing is its name and one reason, with no rows under it.
    fireEvent.click(entry(/^Infrastructure files/))
    expect(screen.getByRole('region', { name: 'Infrastructure files' })).toHaveTextContent(
      /^Infrastructure filesNothing found in Terraform, CloudFormation, Helm or Kubernetes files\.$/,
    )
  })

  it('opens on the first part with something to fix', () => {
    const parts = [
      part({}),
      part({ id: 'hosting', name: 'Hosting config', state: 'issues', to_fix: 2 }),
    ]
    render(
      <MemoryRouter>
        <CloudSections
          overview={overviewOf([], { setup_files: setup({ state: 'issues', to_fix: 2, parts }) })}
          providers={[]}
          showApp={false}
        />
      </MemoryRouter>,
    )
    expect(entry(/^Hosting config/)).toHaveAttribute('aria-current', 'page')
    expect(screen.getByRole('region', { name: 'Hosting config' })).toBeInTheDocument()
  })

  it('shows 25 of a part’s issues, then more', () => {
    const issues = Array.from({ length: 27 }, (_, n) => issue(n + 1))
    const parts = [part({ state: 'issues', to_fix: 27, issues })]
    open('workflows', { setup_files: setup({ state: 'issues', to_fix: 27, parts }) })
    const ci = within(screen.getByRole('region', { name: 'CI workflows' }))
    expect(ci.getByText('Showing 25 of 27')).toBeInTheDocument()
    expect(ci.queryByText('Issue 26')).toBeNull()
    fireEvent.click(ci.getByRole('button', { name: 'Load more' }))
    expect(ci.getByText('Issue 27')).toBeInTheDocument()
  })

  it('says plainly what couldn’t be checked, and names the app when several are in view', () => {
    const unchecked = ['Shop: zizmor isn’t installed in the worker.']
    const parts = [
      part({ state: 'not_checked', issues: [issue(3)], unchecked }),
      part({ id: 'hosting', name: 'Hosting config', state: 'not_checked' }),
    ]
    open('workflows', { setup_files: setup({ state: 'not_checked', parts, unchecked }) }, true)
    expect(entry(/^CI workflows/)).toHaveAccessibleName('CI workflows Couldn’t check')
    expect(entry(/^Hosting config/)).toHaveAccessibleName('Hosting config Couldn’t check')
    const ci = within(screen.getByRole('region', { name: 'CI workflows' }))
    expect(ci.getAllByText('Couldn’t check')).toHaveLength(1) // the heading line
    expect(
      within(ci.getByRole('list', { name: 'Couldn’t check' })).getByRole('listitem'),
    ).toHaveTextContent('Couldn’t check Shop: zizmor isn’t installed in the worker.')
    expect(ci.getByRole('button', { name: /^Issue 3/ })).toHaveTextContent('Shop')
  })
})

const pkg = (name: string, over: Partial<ImagePackage> = {}): ImagePackage => ({
  name,
  version: '1.0-1',
  kind: '',
  path: '',
  fixed_version: '1.0-2',
  severity: 'high',
  advisories: 1,
  exploited: 0,
  top: [{ id: `CVE-2024-${name.length}000`, severity: 'high', title: '', fixed_version: '1.0-2', link: 'https://nvd.example/x', exploited: false }], // prettier-ignore
  ...over,
})

const image = (over: Partial<BaseImage> = {}): BaseImage => ({
  app_id: 1,
  app_name: 'Shop',
  image: 'node:20-bookworm',
  file: 'Dockerfile',
  line: 1,
  stage: 'final stage',
  state: 'scanned',
  reason: '',
  os: 'debian 12.5',
  end_of_life: false,
  packages: 2,
  advisories: 4,
  exploited: 1,
  severity: 'critical',
  counts: { critical: 1, high: 3 },
  top: [
    pkg('libc6', {
      severity: 'critical',
      advisories: 3,
      exploited: 1,
      fixed_version: '',
      top: [
        { id: 'CVE-2023-4911', severity: 'high', title: '', fixed_version: 'a', link: 'https://nvd.example/1', exploited: true }, // prettier-ignore
      ],
    }),
    pkg('openssl'),
  ],
  newer: [],
  issue_id: 77,
  ...over,
})

const boxes = (over: Partial<CloudOverview['containers']>): CloudOverview['containers'] => ({
  state: 'issues',
  to_fix: 1,
  read_at: READ,
  note: '',
  unchecked: [],
  files: 2,
  issues: [],
  images: [],
  ...over,
})

describe('Containers', () => {
  it('is one entry and one line when the repo has no Dockerfile or compose file', () => {
    const note = 'No Dockerfile or compose file in the repo.'
    open('containers', { containers: boxes({ state: 'nothing', to_fix: 0, note }) })
    expect(entry(/^Containers/)).toHaveAttribute('aria-current', 'page')
    expect(screen.getByRole('region', { name: 'Containers' })).toHaveTextContent(
      /^ContainersNo Dockerfile or compose file in the repo\.$/,
    )
  })

  it('shows 25 file issues, then more', () => {
    const issues = Array.from({ length: 27 }, (_, n) => issue(n + 1))
    open('dockerfiles', { containers: boxes({ to_fix: 27, issues }) })
    const files = within(screen.getByRole('region', { name: 'Dockerfile and compose files' }))
    expect(files.getByText('Showing 25 of 27')).toBeInTheDocument()
    expect(files.queryByText('Issue 26')).toBeNull()
    fireEvent.click(files.getByRole('button', { name: 'Load more' }))
    expect(files.getByText('Issue 27')).toBeInTheDocument()
  })

  it('counts file issues and image holes apart, each on its own entry', () => {
    const issues = [issue(5, { code: 'SF-CLD-908', title: 'Compose publishes a database port' })]
    open('dockerfiles', { containers: boxes({ to_fix: 2, issues, images: [image()] }) })
    expect(entry(/^Dockerfiles and compose/)).toHaveAccessibleName(
      'Dockerfiles and compose 1 to fix',
    )
    expect(entry(/^Base images/)).toHaveAccessibleName('Base images 1 to fix')
    const files = within(screen.getByRole('region', { name: 'Dockerfile and compose files' }))
    expect(files.getByText('2 files')).toBeInTheDocument()
    expect(files.getByText('1 to fix')).toBeInTheDocument()
    expect(files.getByRole('button', { name: /^Compose publishes/ })).toBeInTheDocument()
    fireEvent.click(entry(/^Base images/))
    expect(
      within(screen.getByRole('region', { name: 'Base images' })).getByText('1 to fix'),
    ).toBeInTheDocument()
  })

  it('opens an image’s packages, worst first, with what fixes each', () => {
    open('base-images', { containers: boxes({ images: [image()] }) })
    const row = within(screen.getByRole('article', { name: 'node:20-bookworm' }))
    expect(row.getByText(/Debian 12\.5/)).toBeInTheDocument()
    expect(row.getByText('Dockerfile')).toBeInTheDocument()
    expect(row.getByText('2 packages · 4 holes')).toBeInTheDocument()
    expect(row.getByText('1 exploited in the wild')).toBeInTheDocument()
    expect(row.queryByRole('list')).toBeNull()
    const button = row.getByRole('button', { name: /node:20-bookworm/ })
    expect(button).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(button)
    expect(button).toHaveAttribute('aria-expanded', 'true')
    const packages = within(row.getByRole('list', { name: 'Packages in node:20-bookworm' }))
    const [first, second] = packages.getAllByRole('listitem')
    expect(first).toHaveTextContent('libc6 1.0-1')
    // Its holes are fixed in different versions: no single one is claimed.
    expect(first).toHaveTextContent('Fixed in different versions per hole')
    expect(first).toHaveTextContent('and 2 more')
    expect(within(first).getByRole('link', { name: 'CVE-2023-4911' })).toHaveAttribute(
      'href',
      'https://nvd.example/1',
    )
    expect(second).toHaveTextContent('openssl 1.0-1Fixed in 1.0-2')
    expect(row.getByRole('link', { name: 'Open issue' })).toHaveAttribute('href', '/issues/77')
    expect(row.getByText('SF-CLD-911')).toBeInTheDocument()
  })

  it('says what kind a library is and where in the image it sits', () => {
    const path = 'usr/local/lib/node_modules/npm/node_modules/semver/package.json'
    const top = [
      pkg('semver', { version: '7.5.0', kind: 'Node.js', path }),
      // The same library twice, at two versions: two rows.
      pkg('semver', { version: '5.7.1', kind: 'Node.js', path: 'app/node_modules/semver' }),
      pkg('openssl'),
    ]
    open('base-images', { containers: boxes({ images: [image({ top, packages: 3 })] }) })
    const row = within(screen.getByRole('article', { name: 'node:20-bookworm' }))
    fireEvent.click(row.getByRole('button', { name: /node:20-bookworm/ }))
    const packages = within(row.getByRole('list', { name: 'Packages in node:20-bookworm' }))
    const [first, second, third] = packages.getAllByRole('listitem')
    expect(first).toHaveTextContent('semver 7.5.0Node.jsFixed in 1.0-2')
    expect(within(first).getByText(path)).toBeInTheDocument()
    expect(second).toHaveTextContent('semver 5.7.1Node.js')
    expect(third).toHaveTextContent('openssl 1.0-1Fixed in 1.0-2')
  })

  it('shows the first packages of a long list, then the rest', () => {
    const top = Array.from({ length: 11 }, (_, i) => pkg(`package-${i}`))
    open('base-images', { containers: boxes({ images: [image({ top, packages: 11 })] }) })
    const row = within(screen.getByRole('article', { name: 'node:20-bookworm' }))
    fireEvent.click(row.getByRole('button', { name: /node:20-bookworm/ }))
    expect(row.getAllByRole('listitem')).toHaveLength(8)
    expect(row.getByText('Showing 8 of 11 packages')).toBeInTheDocument()
    fireEvent.click(row.getByRole('button', { name: 'Show more' }))
    expect(row.getAllByRole('listitem')).toHaveLength(11)
    expect(row.queryByRole('button', { name: 'Show more' })).toBeNull()
  })

  it('names the newer tag with the fewest holes on the row and lists each when opened', () => {
    const newer = [
      { image: 'node:24-bookworm', os: 'debian 12.9', advisories: 0, packages: 0, fewer: 4, exploited: 0 }, // prettier-ignore
      { image: 'node:20-trixie', os: 'debian 13.1', advisories: 1, packages: 1, fewer: 3, exploited: 0 }, // prettier-ignore
    ]
    open('base-images', { containers: boxes({ images: [image({ newer })] }) })
    const row = within(screen.getByRole('article', { name: 'node:20-bookworm' }))
    expect(row.getByText('node:24-bookworm').parentElement).toHaveTextContent(
      'node:24-bookworm has 4 fewer',
    )
    expect(row.queryByText('node:20-trixie')).toBeNull()
    fireEvent.click(row.getByRole('button', { name: /node:20-bookworm/ }))
    expect(row.getByText(/^Change/)).toHaveTextContent(
      'Change FROM to node:24-bookworm and rebuild.',
    )
    expect(row.queryByText(/to a newer tag of this image/)).toBeNull()
    const tags = within(row.getByRole('list', { name: 'Newer tags of node:20-bookworm' }))
    const [first, second] = tags.getAllByRole('listitem')
    expect(first).toHaveTextContent('node:24-bookwormDebian 12.9 · No known holes · 4 fewer')
    expect(second).toHaveTextContent('node:20-trixieDebian 13.1 · 1 hole · 3 fewer')
  })

  it('keeps the general fix when no newer tag has fewer holes', () => {
    open('base-images', { containers: boxes({ images: [image()] }) })
    const row = within(screen.getByRole('article', { name: 'node:20-bookworm' }))
    expect(row.queryByText(/fewer/)).toBeNull()
    fireEvent.click(row.getByRole('button', { name: /node:20-bookworm/ }))
    expect(row.getByText(/^Move/)).toHaveTextContent(
      'Move FROM to a newer tag of this image and rebuild.',
    )
    expect(row.queryByRole('list', { name: /^Newer tags/ })).toBeNull()
  })

  it('says why an image wasn’t read, and that one has no holes; neither opens', () => {
    const refused = image({
      image: 'registry.internal.example/base:1',
      file: 'jobs/Dockerfile',
      state: 'refused',
      reason: 'It isn’t on a public registry SecFlash reads.',
      os: '',
      packages: 0,
      top: [],
      issue_id: null,
    })
    const failed = image({ image: 'node:99', file: 'old/Dockerfile', state: 'failed', reason: 'The registry has no public image with that name and tag.', top: [] }) // prettier-ignore
    const clean = image({ image: 'alpine:3.20', file: 'tiny/Dockerfile', packages: 0, top: [] })
    const group = boxes({ state: 'clear', to_fix: 0, images: [refused, failed, clean] })
    open('base-images', { containers: group }, true)
    const first = screen.getByRole('article', { name: 'registry.internal.example/base:1' })
    expect(first).toHaveTextContent('Not read. It isn’t on a public registry SecFlash reads.')
    expect(first).toHaveTextContent('jobs/Dockerfile · final stage · Shop')
    expect(screen.getByRole('article', { name: 'node:99' })).toHaveTextContent(
      'Couldn’t check. The registry has no public image with that name and tag.',
    )
    expect(screen.getByRole('article', { name: 'alpine:3.20' })).toHaveTextContent(
      'No packages with known holes',
    )
    expect(
      within(screen.getByRole('region', { name: 'Base images' })).queryAllByRole('button'),
    ).toHaveLength(0)
  })
})

describe('Servers', () => {
  const server = (over: Record<string, unknown>) => ({
    id: 1,
    name: 'harbor-prod-1',
    host: '203.0.113.24',
    is_local: true,
    status: 'done',
    audited_at: READ,
    to_fix: 2,
    protections_on: 5,
    protections_off: 2,
    packages_to_update: 7,
    reboot_needed: true,
    ...over,
  })
  const group = (servers: ReturnType<typeof server>[], over = {}) =>
    ({
      state: 'issues',
      to_fix: 2,
      read_at: READ,
      note: '',
      unchecked: [],
      servers,
      ...over,
    }) as CloudOverview['servers']

  it('is one line when there is no server', () => {
    open('servers', { servers: group([], { state: 'nothing', note: 'No server added.' }) })
    expect(screen.getByRole('region', { name: 'Servers' })).toHaveTextContent(
      /^ServersNo server added\.$/,
    )
  })

  it('sums up each server and links to its page', () => {
    const outside = server({ id: 2, name: 'edge', host: 'edge.example', to_fix: 0, protections_on: 0, protections_off: 0, packages_to_update: null, reboot_needed: null }) // prettier-ignore
    const never = server({ id: 3, name: 'new', status: null, audited_at: null, to_fix: 0, packages_to_update: 0, reboot_needed: false }) // prettier-ignore
    open('servers', { servers: group([server({}), outside, never]) })
    expect(entry(/^Servers/)).toHaveAccessibleName('Servers 2 to fix')
    expect(screen.getByRole('navigation', { name: 'Cloud' })).not.toHaveTextContent('edge')
    const region = within(screen.getByRole('region', { name: 'Servers' }))
    expect(region.getByText(/^Audited /)).toBeInTheDocument()
    const [first, second, third] = region.getAllByRole('link')
    expect(first).toHaveAttribute('href', '/servers/1')
    expect(first).toHaveTextContent(
      'harbor-prod-1203.0.113.245 on · 2 off7 to updateNeeded2 to fix',
    )
    // Only seen from outside: what is inside isn't guessed.
    expect(second).toHaveTextContent('edgeedge.exampleNot verified––Nothing to fix')
    expect(third).toHaveTextContent('Up to dateNot neededCouldn’t checkNot audited yet')
  })
})
