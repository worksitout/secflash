// Tests for the Server page's new sections: machine health (a reading, none yet, inside checks off,
// a failed reading), what the newest audit saw (system, ports, containers, packages, accounts) and
// uptime of other servers. Each says when a part couldn't be checked, never reads as clean.
// Uses: vitest, @testing-library/react, @testing-library/user-event, MachineHealthCard,
// ServerInventory, UptimeCard.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { MachineHealthCard } from './MachineHealthCard'
import { ServerInventory } from './ServerInventory'
import { UptimeCard } from './UptimeCard'

let audit: unknown = null
let uptime: unknown = null

vi.mock('@/api/hooks-servers', () => ({
  useLatestAudit: () => ({ data: audit }),
  useServerUptime: () => ({ data: uptime }),
}))

let packagePage: unknown = {
  items: [],
  total: 0,
  counts: { all: 0, threat: 0, outdated: 0, dev: 0 },
}
const asked: string[] = []
vi.mock('@/api/hooks-inventory', () => ({
  useServerPackages: (_id: number, q: string, filter: string) => {
    asked.push(`${q}|${filter}`)
    return { data: { pages: [packagePage] }, hasNextPage: false, isFetchingNextPage: false }
  },
}))

const reading = {
  memory: { total_mb: 3800, available_mb: 1900, used_pct: 50 },
  swap: { total_mb: 4000, used_pct: 10 },
  load: { one: 0.5, five: 0.4, fifteen: 0.3, cpus: 2 },
  pressure: { memory: 0.1, cpu: 0.2, io: 0 },
  oom_kills: 2,
  uptime_seconds: 90000,
  disks: [{ mount: '/', total_gb: 38, used_pct: 75 }],
  containers: [
    { name: 'secflash-api-1', memory_mb: 125 },
    { name: 'secflash-worker-1', memory_mb: 119 },
  ],
}

const done = (data: Record<string, unknown>) => ({ status: 'done', data, findings: [] })
const show = (node: React.ReactNode) => render(<MemoryRouter>{node}</MemoryRouter>)
const openTab = async (name: RegExp) =>
  userEvent.setup().click(screen.getByRole('tab', { name }))

describe('Machine health', () => {
  it('shows memory, disks, load and the biggest containers', () => {
    show(<MachineHealthCard server={{ health: reading, health_at: '2026-11-05T10:00:00Z' }} />)
    const card = screen.getByRole('region', { name: 'Machine health' })
    expect(within(card).getByText('Memory')).toBeInTheDocument()
    expect(within(card).getByText('50%')).toBeInTheDocument()
    expect(within(card).getByText('Disk /')).toBeInTheDocument()
    expect(within(card).getByText('75%')).toBeInTheDocument()
    expect(card).toHaveTextContent('0.50 on 2 CPUs')
    expect(card).toHaveTextContent('secflash-api-1')
    expect(card).toHaveTextContent('2 processes killed for lack of memory since the last boot')
  })

  it('says so before the first reading', () => {
    show(<MachineHealthCard server={{ health: {}, health_at: null }} />)
    expect(screen.getByRole('region', { name: 'Machine health' })).toHaveTextContent(
      'No reading yet',
    )
    expect(screen.getByRole('link', { name: 'How to turn on inside checks' })).toBeInTheDocument()
  })

  it('shows the last reading with the reason when the newest one failed', () => {
    const health = { ...reading, error: 'could not reach host-audit' }
    show(<MachineHealthCard server={{ health, health_at: '2026-11-05T10:00:00Z' }} />)
    const card = screen.getByRole('region', { name: 'Machine health' })
    expect(card).toHaveTextContent('could not reach host-audit')
    expect(within(card).getByText('50%')).toBeInTheDocument()
  })
})

describe('What the audit saw', () => {
  it('shows nothing before a finished audit', () => {
    audit = { status: 'running', data: {}, findings: [] }
    const { container } = show(<ServerInventory serverId={1} isLocal />)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows the system, with a reboot and the end of support', () => {
    audit = done({
      os: { pretty_name: 'Ubuntu 24.04 LTS', end_of_life: '2029-05-31' },
      kernel: { running: '6.8.0-45', newest: '6.8.0-100', reboot_needed: true },
    })
    show(<ServerInventory serverId={1} isLocal />)
    const card = screen.getByRole('region', { name: 'System' })
    expect(card).toHaveTextContent('Ubuntu 24.04 LTS')
    expect(card).toHaveTextContent('2029-05-31')
    expect(card).toHaveTextContent('Reboot needed: 6.8.0-100 is installed')
  })

  it('puts each port in plain words', async () => {
    audit = done({
      ports: [
        { port: 22, addresses: ['0.0.0.0'], scope: 'public', exposure: 'public', container: '' },
        { port: 9100, addresses: ['::'], scope: 'public', exposure: 'firewalled', container: '' },
        {
          port: 5432,
          addresses: ['127.0.0.1'],
          scope: 'local',
          exposure: 'local',
          container: 'db-1',
        },
        { port: 8081, addresses: ['0.0.0.0'], scope: 'public', exposure: 'unknown', container: '' },
      ],
    })
    show(<ServerInventory serverId={1} isLocal />)
    await openTab(/^Ports/)
    const card = screen.getByRole('region', { name: 'Ports' })
    expect(within(card).getByText('Open to the internet')).toBeInTheDocument()
    expect(within(card).getByText('Blocked from outside')).toBeInTheDocument()
    expect(within(card).getByText('This server only')).toBeInTheDocument()
    expect(within(card).getByText('Not checked from outside')).toBeInTheDocument()
    expect(within(card).getByText('db-1')).toBeInTheDocument()
  })

  it('lists open ports of another server, new ones marked, and why IPv6 was skipped', async () => {
    audit = done({
      open_ports: [22, 8080],
      new_ports: [8080],
      ipv6: { checked: false, reason: 'This server has no IPv6 address.' },
    })
    show(<ServerInventory serverId={2} isLocal={false} />)
    await openTab(/^Ports/)
    const card = screen.getByRole('region', { name: 'Ports' })
    expect(card).toHaveTextContent('8080 (new)')
    expect(card).toHaveTextContent('This server has no IPv6 address.')
  })

  it('shows containers with what stands out', async () => {
    audit = done({
      docker_found: true,
      containers: [
        {
          id: 'a',
          name: 'risky',
          image: 'app:1',
          running: true,
          restart_count: 9,
          oom_killed: false,
          privileged: true,
          network_host: false,
          pid_host: false,
          runs_as_root: true,
          memory_limit_mb: null,
          docker_socket: true,
          host_root: false,
          log_rotation: true,
          cap_add: [],
          published: [],
        },
      ],
    })
    show(<ServerInventory serverId={1} isLocal />)
    await openTab(/^Containers/)
    const card = screen.getByRole('region', { name: 'Containers' })
    expect(card).toHaveTextContent('risky')
    for (const flag of ['Privileged', 'Docker socket', 'Runs as root', 'No memory cap'])
      expect(card).toHaveTextContent(flag)
    expect(card).toHaveTextContent('Restarted 9 times')
  })

  it('says why packages were not checked, never that all is well', () => {
    audit = done({ packages: { checked: false, reason: 'Trivy exited 1: no network' } })
    show(<ServerInventory serverId={1} isLocal />)
    expect(screen.getByRole('region', { name: 'Unpatched packages' })).toHaveTextContent(
      'Not checked: Trivy exited 1: no network',
    )
  })

  it('lists packages worst first with the totals', () => {
    audit = done({
      packages: {
        checked: true,
        fixable: 3,
        counts: { critical: 1, high: 1, medium: 1, low: 0 },
        known_exploited: 1,
        packages: 2,
        top: [
          {
            package: 'openssl',
            installed: '1.0',
            fixed: '2.0',
            worst: 'critical',
            holes: 2,
            cves: ['CVE-1'],
            known_exploited: ['CVE-1'],
          },
        ],
      },
    })
    show(<ServerInventory serverId={1} isLocal />)
    const card = screen.getByRole('region', { name: 'Unpatched packages' })
    expect(card).toHaveTextContent('3 fixes waiting')
    expect(card).toHaveTextContent('1 being exploited')
    expect(within(card).getByText('openssl')).toBeInTheDocument()
  })

  it('says a clean package check is clean', () => {
    audit = done({
      packages: {
        checked: true,
        fixable: 0,
        counts: { critical: 0, high: 0, medium: 0, low: 0 },
        known_exploited: 0,
        packages: 0,
        top: [],
      },
    })
    show(<ServerInventory serverId={1} isLocal />)
    expect(screen.getByRole('region', { name: 'Unpatched packages' })).toHaveTextContent(
      'No security fixes are waiting',
    )
  })

  it('shows accounts and SSH keys by fingerprint', async () => {
    audit = done({
      accounts: {
        readable: true,
        uid0_extra: [],
        empty_password: [],
        login_users: ['root', 'alice'],
        admin_groups: { sudo: ['alice'] },
        nopasswd: ['alice'],
        ssh_keys: [{ user: 'root', type: 'ssh-ed25519', fingerprint: 'SHA256:abc' }],
      },
    })
    show(<ServerInventory serverId={1} isLocal />)
    await openTab(/^Accounts/)
    const card = screen.getByRole('region', { name: 'Accounts and SSH keys' })
    expect(card).toHaveTextContent('root, alice')
    expect(card).toHaveTextContent('SHA256:abc')
  })

  it('shows every package with its threat, and searches on the server', async () => {
    audit = done({ inside: true })
    packagePage = {
      items: [
        {
          ecosystem: 'Debian:12',
          name: 'openssl',
          version: '3.0.11',
          latest: '',
          outdated: false,
          exposure: 'server',
          direct: null,
          licence: '',
          licence_from_registry: false,
          found_in: [],
          threats: [
            {
              ref: 'CVE-1',
              code: 'SF-THR-103',
              severity: 'high',
              exploited: false,
              state: 'affects',
              fixed_version: '3.0.15',
              link: 'https://osv.dev/vulnerability/CVE-1',
            },
          ],
        },
      ],
      total: 1,
      counts: { all: 412, threat: 1, outdated: 0, dev: 0 },
    }
    const user = userEvent.setup()
    show(<ServerInventory serverId={1} isLocal />)
    expect(screen.getByRole('tab', { name: 'Packages 412' })).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'Packages' })
    expect(table).toHaveTextContent('openssl')
    expect(table).toHaveTextContent('Fixed in 3.0.15')
    await user.click(screen.getByRole('button', { name: 'Has a threat 1' }))
    expect(asked).toContain('|threat')
    packagePage = { items: [], total: 0, counts: { all: 0, threat: 0, outdated: 0, dev: 0 } }
  })

  it('says the rest needs SecFlash on a box with only outside checks', async () => {
    audit = done({ outside: true, open_ports: [22, 443], new_ports: [] })
    show(<ServerInventory serverId={2} isLocal={false} />)
    expect(screen.getByText(/Packages need SecFlash on that box/)).toBeInTheDocument()
    await openTab(/^Containers/)
    expect(screen.getByText(/Containers need SecFlash on that box/)).toBeInTheDocument()
    await openTab(/^Accounts/)
    expect(screen.getByText(/Accounts and SSH keys need SecFlash on that box/)).toBeInTheDocument()
    await openTab(/^Ports/)
    expect(screen.getByRole('region', { name: 'Ports' })).toHaveTextContent('22, 443')
  })

  it('names the parts that could not be read', () => {
    audit = done({ inventory_errors: ['accounts'], inventory_error: '' })
    show(<ServerInventory serverId={1} isLocal />)
    expect(screen.getByText(/Could not read: accounts/)).toBeInTheDocument()
  })
})

describe('Server uptime', () => {
  it('shows the state and uptime of another server', () => {
    uptime = { available: true, known: true, healthy: true, uptime: { '24h': 1, '7d': 0.9995 } }
    show(<UptimeCard serverId={2} />)
    const card = screen.getByRole('region', { name: 'Uptime' })
    expect(card).toHaveTextContent('Answering')
    expect(card).toHaveTextContent('100%')
    expect(card).toHaveTextContent('99.95%')
  })

  it('shows a server that stopped answering', () => {
    uptime = { available: true, known: true, healthy: false, uptime: {} }
    show(<UptimeCard serverId={2} />)
    expect(screen.getByRole('region', { name: 'Uptime' })).toHaveTextContent('Not answering')
  })

  it('says when the first check has not come in', () => {
    uptime = { available: true, known: false }
    show(<UptimeCard serverId={2} />)
    expect(screen.getByRole('region', { name: 'Uptime' })).toHaveTextContent('first check')
  })
})
