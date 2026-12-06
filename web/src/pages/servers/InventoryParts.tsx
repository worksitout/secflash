// The parts of a server's Inventory: the system facts above the tabs, then ports, containers, packages
// (unpatched first, then the whole list) and accounts with SSH keys. Each takes its part of the
// audit's data and puts it in plain words; a part that wasn't checked says why, and a part that
// needs SecFlash on that box says so. It never reads as clean.
// Uses: EmptyState (StateNote), components/inventory/InventoryTable, ui/card, ServerPackages,
// auditData, react-router. Used by: ServerInventory.
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { StateNote } from '@/components/EmptyState'
import { InventoryTable, MONO, Muted } from '@/components/inventory/InventoryTable'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import type { AccountsData, AuditData, ContainerRow, PackagesData, PortRow } from './auditData'
import { ServerPackages } from './ServerPackages'

function Part({
  title,
  note,
  children,
}: {
  title: string
  note?: string
  children: ReactNode
}) {
  return (
    <div role="region" aria-label={title} className="space-y-3">
      {note && <p className="text-sm text-muted">{note}</p>}
      {children}
    </div>
  )
}

/** What an outside-only server can't show. */
export function NeedsInside({ what, isLocal }: { what: string; isLocal: boolean }) {
  return (
    <StateNote tone="info">
      {what} {isLocal ? 'need the inside checks.' : 'need SecFlash on that box.'}{' '}
      <Link to="/docs/server-inside-checks">How the inside checks work</Link>
    </StateNote>
  )
}

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[12rem_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-muted">{label}</dt>
          <dd className="text-fg">{value}</dd>
        </div>
      ))}
    </dl>
  )
}

export function SystemSection({ data }: { data: AuditData }) {
  const { os, kernel } = data
  const name = os?.pretty_name || [os?.id, os?.version_id].filter(Boolean).join(' ')
  const rows: [string, ReactNode][] = []
  if (name) rows.push(['System', name])
  if (os?.end_of_life) rows.push(['Security updates until', os.end_of_life])
  if (kernel?.running) rows.push(['Kernel', <span className={MONO}>{kernel.running}</span>])
  if (kernel?.reboot_needed === true)
    rows.push(['Reboot', `Reboot needed: ${kernel.newest} is installed`])
  if (kernel?.reboot_needed === false) rows.push(['Reboot', 'Not needed'])
  return rows.length ? (
    <Card role="region" aria-label="System" className="mb-4">
      <CardHeader>
        <CardTitle>System</CardTitle>
      </CardHeader>
      <CardBody>
        <Facts rows={rows} />
      </CardBody>
    </Card>
  ) : null
}

const EXPOSURE: Record<PortRow['exposure'], string> = {
  public: 'Open to the internet',
  firewalled: 'Blocked from outside',
  private: 'Private network only',
  local: 'This server only',
  unknown: 'Not checked from outside',
}

function Ipv6Note({ ipv6 }: { ipv6: NonNullable<AuditData['ipv6']> }) {
  const only = ipv6.only_ipv6 ?? []
  const text = !ipv6.checked
    ? `IPv6 not tested: ${ipv6.reason}`
    : only.length
      ? `Open on IPv6 but not IPv4: ${only.join(', ')}`
      : 'IPv6 and IPv4 show the same ports.'
  return <p className="text-sm text-muted">{text}</p>
}

function OpenPorts({ open, fresh }: { open: number[]; fresh: number[] }) {
  if (!open.length) return <p className="text-sm text-muted">No common port answers from outside.</p>
  return (
    <p className="text-sm text-fg">
      Open from outside:{' '}
      <span className={MONO}>
        {open.map((p) => (fresh.includes(p) ? `${p} (new)` : String(p))).join(', ')}
      </span>
    </p>
  )
}

export function PortsPart({ data, isLocal }: { data: AuditData; isLocal: boolean }) {
  const { ports, open_ports: open, ipv6 } = data
  if (!ports?.length && !open)
    return (
      <Part title="Ports">
        <StateNote tone="neutral">No ports were read by the newest audit.</StateNote>
      </Part>
    )
  return (
    <Part
      title="Ports"
      note={
        data.firewall
          ? `Reachability comes from your ${data.firewall} firewall rules.`
          : isLocal
            ? 'Reachability is tested from this server, so a firewall at your host is not counted: a port shown open may still be blocked there. Connect Hetzner or DigitalOcean under Integrations for the real rules.'
            : undefined
      }
    >
      {ports?.length ? (
        <InventoryTable
          label="Ports"
          head={['Port', 'Bound to', 'Container', 'Reachable']}
          rows={ports.map((row) => [
            <span key="port" className={MONO}>
              {row.port}
            </span>,
            <span key="bound" className={MONO}>
              {row.addresses.join(', ') || 'all'}
            </span>,
            row.container,
            EXPOSURE[row.exposure],
          ])}
        />
      ) : (
        <OpenPorts open={open ?? []} fresh={data.new_ports ?? []} />
      )}
      {!ports?.length && !isLocal && (
        <NeedsInside what="What each port runs and which container holds it" isLocal={isLocal} />
      )}
      {ipv6 && <Ipv6Note ipv6={ipv6} />}
    </Part>
  )
}

function flags(c: ContainerRow): string[] {
  const out: string[] = []
  if (c.privileged) out.push('Privileged')
  if (c.docker_socket) out.push('Docker socket')
  if (c.host_root) out.push('Whole disk mounted')
  if (c.network_host) out.push('Host network')
  if (c.pid_host) out.push('Host processes')
  if (c.runs_as_root) out.push('Runs as root')
  if (c.memory_limit_mb === null) out.push('No memory cap')
  if (!c.log_rotation) out.push('Logs not rotated')
  if (c.oom_killed) out.push('Ran out of memory')
  return out
}

function containerStatus(c: ContainerRow): string {
  if (!c.running) return 'Stopped'
  return c.restart_count >= 5 ? `Restarted ${c.restart_count} times` : 'Running'
}

export function ContainersPart({ data, isLocal }: { data: AuditData; isLocal: boolean }) {
  const rows = data.containers
  if (!rows)
    return (
      <Part title="Containers">
        <NeedsInside what="Containers" isLocal={isLocal} />
      </Part>
    )
  return (
    <Part title="Containers">
      {!rows.length ? (
        <p className="text-sm text-muted">
          {data.docker_found ? 'No containers on this server.' : "Docker's files weren't found."}
        </p>
      ) : (
        <InventoryTable
          label="Containers"
          head={['Name', 'Image', 'Status', 'Stands out']}
          rows={rows.map((c) => [
            c.name,
            <span key="image" className={`${MONO} block max-w-64 truncate`}>
              {c.image}
            </span>,
            containerStatus(c),
            <Muted key="flags">{flags(c).join(' · ')}</Muted>,
          ])}
        />
      )}
    </Part>
  )
}

function Unpatched({ packages }: { packages: PackagesData }) {
  if (!packages.checked)
    return <StateNote tone="attention">Not checked: {packages.reason}</StateNote>
  if (!packages.fixable) return <StateNote tone="good">No security fixes are waiting.</StateNote>
  const { counts } = packages
  return (
    <>
      <p className="text-sm text-fg">
        {packages.fixable} fix{packages.fixable === 1 ? '' : 'es'} waiting in {packages.packages}{' '}
        package{packages.packages === 1 ? '' : 's'}: {counts.critical} critical, {counts.high} high,{' '}
        {counts.medium} medium, {counts.low} low
        {packages.known_exploited > 0 && ` · ${packages.known_exploited} being exploited`}
      </p>
      <InventoryTable
        label="Unpatched packages"
        head={['Package', 'Installed', 'Fixed in', 'Holes', 'Worst']}
        rows={packages.top.map((row) => [
          row.package,
          <span key="installed" className={MONO}>
            {row.installed}
          </span>,
          <span key="fixed" className={MONO}>
            {row.fixed}
          </span>,
          row.holes,
          <span key="worst" className="capitalize">
            {row.worst}
          </span>,
        ])}
      />
    </>
  )
}

export function PackagesPart({
  packages,
  serverId,
  isLocal,
}: {
  packages?: PackagesData
  serverId: number
  isLocal: boolean
}) {
  return (
    <div className="space-y-6">
      {packages ? (
        <Part title="Unpatched packages">
          <Unpatched packages={packages} />
        </Part>
      ) : (
        <NeedsInside what="Packages" isLocal={isLocal} />
      )}
      <ServerPackages serverId={serverId} />
    </div>
  )
}

const list = (names?: string[]) => (names?.length ? names.join(', ') : 'None')

export function AccountsPart({
  accounts,
  isLocal,
}: {
  accounts?: AccountsData
  isLocal: boolean
}) {
  if (!accounts)
    return (
      <Part title="Accounts and SSH keys">
        <NeedsInside what="Accounts and SSH keys" isLocal={isLocal} />
      </Part>
    )
  const groups = Object.entries(accounts.admin_groups ?? {})
  const keys = accounts.ssh_keys ?? []
  return (
    <Part title="Accounts and SSH keys">
      <Card>
        <CardBody>
          <Facts
            rows={[
              ['Can log in', list(accounts.login_users)],
              ['Extra root accounts', list(accounts.uid0_extra)],
              ['Empty passwords', list(accounts.empty_password)],
              ['sudo without a password', list(accounts.nopasswd)],
              ...groups.map(([name, members]): [string, ReactNode] => [
                `Group ${name}`,
                members.join(', '),
              ]),
            ]}
          />
        </CardBody>
      </Card>
      {keys.length > 0 && (
        <InventoryTable
          label="SSH keys"
          head={['Account', 'Key type', 'Fingerprint']}
          rows={keys.map((key) => [
            key.user,
            <span key="type" className={MONO}>
              {key.type}
            </span>,
            <span key="print" className={MONO}>
              {key.fingerprint}
            </span>,
          ])}
        />
      )}
    </Part>
  )
}
