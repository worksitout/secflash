// Tests for the Servers pages: the list shows each server with the local box first, the detail
// page shows its sections, newest audit and schedule picker; only added servers can be removed.
// Protections show real status, copyable "How to turn on" commands and a working Verify.
// Uses: vitest, @testing-library/react, ServersPage, ServerPage. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { ServerPage } from './ServerPage'
import { ServersPage } from './ServersPage'
import userEvent from '@testing-library/user-event'
import { pickOption } from '@/test/select'

const local = {
  id: 1,
  name: 'This server',
  host: 'secflash.dev',
  ssh_port: 22,
  is_local: true,
  schedule_hours: 168,
  created_at: '',
  last_audit_at: null,
  health: {},
  health_at: null,
}
const web = {
  ...local,
  id: 2,
  name: 'Web box',
  host: 'web.example.com',
  ssh_port: 2222,
  is_local: false,
}
const servers = [local, web]
let audit: unknown = null
const updateServer = vi.fn()
const verify = vi.fn()
const item = (over: Record<string, unknown>) => ({
  kind: 'protection',
  what: '',
  ram: '',
  checks: 'inside',
  verifiable: true,
  steps: [],
  docs: '/docs/server-protections',
  status: 'unknown',
  detail: 'Not verified yet.',
  evidence: {},
  verified_at: null,
  verifying: false,
  ...over,
})
let protections: unknown[] = []

let hosted = false
vi.mock('@/api/hooks-install', () => ({ useHosted: () => hosted }))
vi.mock('@/api/hooks-inventory', () => ({
  useServerPackages: () => ({ data: undefined }),
}))

// The malware watch has its own tests (MalwareWatch.test.tsx): nothing read yet here.
vi.mock('@/api/hooks-malware', () => ({ useMalwareWatch: () => ({ data: undefined }) }))

vi.mock('@/api/hooks-servers', () => ({
  useServers: () => ({ data: servers }),
  useServer: (id: number) => ({ data: servers.find((s) => s.id === id) }),
  useAddServer: () => ({ mutate: vi.fn(), reset: vi.fn(), isPending: false }),
  useDeleteServer: () => ({ mutate: vi.fn(), isPending: false }),
  useUpdateServer: () => ({ mutate: updateServer, isPending: false }),
  useLatestAudit: () => ({ data: audit }),
  useServerUptime: () => ({ data: undefined }),
  useStartAudit: () => ({ mutate: vi.fn(), isPending: false }),
  useProtections: () => ({ data: protections }),
  useVerifyProtections: () => ({ mutate: verify, isPending: false }),
  // The updates and backup watch has its own tests (WatchParts.test.tsx): nothing read yet here.
  useServerWatch: () => ({ data: undefined }),
  useSetBackupAlert: () => ({ mutate: vi.fn(), isPending: false }),
  useRecordRestoreTest: () => ({ mutate: vi.fn(), isPending: false }),
}))

beforeEach(() => {
  audit = null
  protections = [
    item({
      id: 'crowdsec',
      name: 'Ban IPs that hammer SSH (CrowdSec)',
      ram: '~150 MB',
      status: 'off',
      detail: 'CrowdSec runs but no firewall bouncer does: it spots attackers and blocks nobody.',
      verified_at: new Date().toISOString(),
      steps: [{ label: 'Start CrowdSec', cmd: 'sudo docker compose up -d crowdsec' }],
    }),
    item({
      id: 'rate_limit',
      name: 'Rate limiting',
      verifiable: false,
      status: 'unavailable',
      detail: 'Needs Caddy built with the caddy-ratelimit plugin.',
    }),
    item({
      id: 'ssh_keys_only',
      kind: 'harden',
      name: 'SSH: keys only',
      checks: 'inside and outside',
      status: 'on',
      detail: 'From the internet SSH only offers publickey.',
      steps: [{ label: 'Turn passwords off', cmd: 'printf PasswordAuthentication no' }],
    }),
  ]
})

function detail(id: number) {
  return render(
    <MemoryRouter initialEntries={[`/servers/${id}`]}>
      <Routes>
        <Route path="/servers/:id" element={<ServerPage />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('Servers', () => {
  it('the list shows every server, the local box first, and an Add server button', () => {
    render(
      <MemoryRouter>
        <ServersPage />
      </MemoryRouter>,
    )
    const links = screen.getAllByRole('link')
    expect(links[0]).toHaveTextContent('This server')
    expect(links[1]).toHaveTextContent('Web box')
    expect(links[1]).toHaveAttribute('href', '/servers/2')
    expect(screen.getByRole('button', { name: /Add server/ })).toBeInTheDocument()
  })

  it('the hosted version says its own box is not checked', () => {
    const note = 'Checks of the box SecFlash runs on are not part of the hosted version.'
    const show = () =>
      render(
        <MemoryRouter>
          <ServersPage />
        </MemoryRouter>,
      )
    show().unmount()
    expect(screen.queryByText(note)).not.toBeInTheDocument()
    hosted = true
    show()
    hosted = false
    expect(screen.getByText(note)).toBeVisible()
  })

  it('the detail shows its three sections; the local box has no Remove', () => {
    detail(1)
    expect(screen.getByRole('heading', { name: 'This server' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Hardening audit' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Protections' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Harden your setup' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Remove/ })).toBeNull()
  })

  it('the schedule picker saves the new schedule and shows when the next audit is due', async () => {
    web.last_audit_at = '2026-10-14T00:00:00Z' as never
    detail(2)
    const picker = screen.getByLabelText('Audit this server')
    expect(picker).toHaveAttribute('data-value', '168')
    expect(screen.getByText(/Next audit:/)).toBeInTheDocument()
    await pickOption(userEvent, picker, '720')
    expect(updateServer).toHaveBeenCalledWith({ id: 2, schedule_hours: 720 }, expect.anything())
    web.last_audit_at = null
  })

  it('an added server shows its host and SSH port and can be removed', () => {
    detail(2)
    expect(screen.getByText(/web\.example\.com · SSH port 2222/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Remove/ })).toBeInTheDocument()
  })

  it('shows the newest audit worst-first with its fix, and Run audit', () => {
    audit = {
      id: 1,
      server_id: 2,
      kind: 'outside',
      status: 'done',
      error: '',
      data: {},
      created_at: '',
      finished_at: new Date().toISOString(),
      findings: [
        {
          check_id: 'server.port_open.5432',
          category: 'security',
          severity: 'critical',
          title: 'PostgreSQL is open to the internet (port 5432)',
          location: 'web.example.com:5432',
          summary: '',
          evidence: {},
          fix: 'Close port 5432 in the firewall.',
        },
      ],
    }
    detail(2)
    expect(screen.getByText('PostgreSQL is open to the internet (port 5432)')).toBeInTheDocument()
    expect(screen.queryByText('Close port 5432 in the firewall.')).toBeNull()
    expect(screen.getByRole('button', { name: /Run audit/ })).toBeEnabled()
    fireEvent.click(screen.getByRole('button', { name: /PostgreSQL is open/ }))
    expect(
      within(screen.getByRole('dialog')).getByText('Close port 5432 in the firewall.'),
    ).toBeInTheDocument()
  })

  it('offers Mark as expected and keeps what is marked apart', () => {
    const row = {
      check_id: 'server.ssh_password',
      category: 'security',
      severity: 'medium',
      title: 'SSH takes passwords',
      location: 'web.example.com:22',
      summary: '',
      evidence: {},
      fix: '',
    }
    audit = {
      status: 'done',
      error: '',
      data: {},
      finished_at: new Date().toISOString(),
      findings: [row],
      expected: [{ ...row, check_id: 'server.other', title: 'A marked one' }],
    }
    detail(2)
    expect(screen.getByRole('button', { name: 'Mark as expected' })).toBeInTheDocument()
    expect(screen.getByText('Marked as expected (1)')).toBeInTheDocument()
  })

  it('does not promise a clean server when everything was marked', () => {
    audit = {
      status: 'done',
      error: '',
      data: {},
      finished_at: new Date().toISOString(),
      findings: [],
      expected: [
        {
          check_id: 'server.port_open.5432',
          category: 'security',
          severity: 'critical',
          title: 'PostgreSQL is open',
          location: 'web.example.com:5432',
          summary: '',
          evidence: {},
          fix: '',
        },
      ],
    }
    detail(2)
    expect(screen.getByText(/Nothing else found/)).toBeInTheDocument()
    expect(screen.queryByText(/No risky ports are open/)).toBeNull()
  })

  it('a running audit disables Run audit', () => {
    audit = { status: 'running', findings: [] }
    detail(2)
    expect(screen.getByRole('button', { name: /Auditing/ })).toBeDisabled()
  })

  it('the local box shows its hardening score and file watch', () => {
    audit = {
      status: 'done',
      error: '',
      finished_at: new Date().toISOString(),
      findings: [],
      data: { inside: true, hardening_index: 62, aide_baseline: true },
    }
    detail(1)
    expect(screen.getByText('62')).toBeInTheDocument()
    expect(screen.getByText(/first fingerprint recorded/)).toBeInTheDocument()
  })

  it('says why the outside checks were skipped, without claiming nothing is open', () => {
    audit = {
      status: 'done',
      error: '',
      finished_at: new Date().toISOString(),
      findings: [],
      data: {
        outside: false,
        outside_skipped: 'Outside checks skipped: host localhost is an internal name.',
        inside: true,
        hardening_index: 70,
      },
    }
    detail(1)
    expect(screen.getByText(/Outside checks skipped: host localhost/)).toBeInTheDocument()
    expect(screen.getByText(/The inside checks found nothing/)).toBeInTheDocument()
    expect(screen.queryByText(/No risky ports are open/)).toBeNull()
  })

  it('the local box links the setup guide when inside checks are off', () => {
    audit = { status: 'done', error: '', finished_at: '', findings: [], data: { inside: false } }
    detail(1)
    expect(screen.getByRole('link', { name: 'How to turn them on' })).toHaveAttribute(
      'href',
      '/docs/server-inside-checks',
    )
  })

  it('groups tunnel alternatives under one heading, unnumbered, and calm when not used', () => {
    protections = [
      item({ id: 'ssh_keys_only', kind: 'harden', name: 'SSH: keys only' }),
      item({ id: 'ssh_wireguard', kind: 'harden', name: 'WireGuard', status: 'on' }),
      item({
        id: 'ssh_tailscale',
        kind: 'harden',
        name: 'Tailscale',
        alternative_to: 'ssh_wireguard',
        status: 'not_used',
        detail: 'WireGuard (wg0) is up, and one tunnel is enough.',
      }),
      item({
        id: 'ssh_nebula',
        kind: 'harden',
        name: 'Nebula',
        alternative_to: 'ssh_wireguard',
        status: 'not_used',
      }),
    ]
    detail(1)
    expect(screen.getByText('Alternatives to WireGuard: one tunnel is enough')).toBeInTheDocument()
    expect(screen.getAllByText('Not in use')).toHaveLength(2)
    expect(screen.getByText('1')).toBeInTheDocument()
    expect(screen.getByText('2')).toBeInTheDocument()
    expect(screen.queryByText('3')).not.toBeInTheDocument() // alternatives aren't more steps
    expect(screen.getByRole('button', { name: 'Verify Tailscale' })).toBeInTheDocument()
  })

  it('has no alternatives heading when there are none', () => {
    protections = [item({ id: 'ssh_wireguard', kind: 'harden', name: 'WireGuard' })]
    detail(1)
    expect(screen.queryByText(/Alternatives to WireGuard/)).not.toBeInTheDocument()
  })

  it('shows each protection with its real status, and Verify queues a check', () => {
    detail(1)
    expect(screen.queryByRole('switch')).toBeNull()
    expect(screen.queryByText(/Coming soon/)).toBeNull()
    // A row is one line: name, status, Verify. What it is and the details live in the pop-up.
    expect(screen.queryByText(/blocks nobody/)).toBeNull()
    expect(screen.getByText('Not available yet')).toBeInTheDocument()
    expect(screen.queryByText(/caddy-ratelimit/)).toBeNull()
    // Not available yet: nothing to verify.
    expect(screen.queryByRole('button', { name: 'Verify Rate limiting' })).toBeNull()
    expect(screen.getByText(/^Verified /)).toBeInTheDocument()
    expect(screen.getByText('Never verified')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Verify SSH: keys only' }))
    expect(verify).toHaveBeenCalledWith({ id: 1, ids: ['ssh_keys_only'] }, expect.anything())
    fireEvent.click(screen.getAllByRole('button', { name: /Verify all/ })[0])
    expect(verify).toHaveBeenCalledWith({ id: 1, ids: ['crowdsec'] }, expect.anything())
    fireEvent.click(screen.getByRole('button', { name: 'Open Rate limiting' }))
    expect(screen.getByRole('dialog')).toHaveTextContent(/caddy-ratelimit/)
  })

  it('clicking a protection opens its details, with the exact command and Copy', () => {
    detail(1)
    expect(screen.queryByText('sudo docker compose up -d crowdsec')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Open Ban IPs that hammer SSH (CrowdSec)' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent(/blocks nobody/)
    expect(screen.getByRole('heading', { name: 'How to turn on' })).toBeInTheDocument()
    expect(screen.getByText('sudo docker compose up -d crowdsec')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument()
  })

  it('a running Verify shows Verifying and disables its button', () => {
    protections = [item({ id: 'diun', name: 'Diun', verifying: true })]
    detail(1)
    expect(screen.getByRole('button', { name: 'Verify Diun' })).toBeDisabled()
    expect(screen.getByText('Verifying')).toBeInTheDocument()
  })

  it('a remote server says what can be checked from outside', () => {
    protections = [
      item({
        id: 'crowdsec',
        name: 'CrowdSec',
        verifiable: false,
        status: 'not_applicable',
        detail: 'Only on the box SecFlash runs on.',
        steps: [{ label: 'x', cmd: 'docker compose up -d crowdsec' }],
      }),
      item({ id: 'ssh_keys_only', kind: 'harden', name: 'SSH: keys only', checks: 'outside' }),
    ]
    detail(2)
    expect(screen.getByText('Can’t check here')).toBeInTheDocument()
    expect(screen.getByText(/From outside, SecFlash can check: SSH: keys only/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Verify CrowdSec' })).toBeNull()
    // A stack protection has no commands to show for another server.
    fireEvent.click(screen.getByRole('button', { name: 'Open CrowdSec' }))
    expect(screen.queryByText('docker compose up -d crowdsec')).toBeNull()
  })
})
