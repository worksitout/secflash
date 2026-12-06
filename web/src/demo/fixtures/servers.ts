// The one demo server, the box SecFlash runs on: its health reading, newest audit with everything
// that saw, uptime answer, protections and what the updates and backup watch last saw. Shapes come
// from pages/servers/auditData.
// Uses: api/schema, pages/servers/auditData, demo/fixtures (protections-data, time, world).
// Used by: demo/fixtures (home), demo/routes.
import type { components } from '@/api/schema'
import type { AuditData, ContainerRow, HealthReading } from '@/pages/servers/auditData'
import { PROTECTIONS } from './protections-data'
import { ago, daysAgo } from './time'
import { SERVER_HOST, SERVER_ID, SERVER_NAME } from './world'

type Audit = components['schemas']['ServerAuditOut']
type Protection = components['schemas']['ProtectionOut']
type Finding = components['schemas']['AuditFinding']
type Watch = components['schemas']['ServerWatchOut']

const HEALTH: HealthReading = {
  memory: { total_mb: 3908, available_mb: 1420, used_pct: 64 },
  swap: { total_mb: 2048, used_pct: 6 },
  load: { one: 0.42, five: 0.51, fifteen: 0.47, cpus: 2 },
  oom_kills: 0,
  uptime_seconds: 19 * 86400,
  disks: [
    { mount: '/', total_gb: 38, used_pct: 58 },
    { mount: '/var/lib/docker', total_gb: 80, used_pct: 41 },
  ],
  containers: [
    { name: 'secflash-api-1', memory_mb: 312 },
    { name: 'secflash-postgres-1', memory_mb: 284 },
    { name: 'secflash-worker-1', memory_mb: 241 },
    { name: 'secflash-web-1', memory_mb: 38 },
    { name: 'secflash-gatus-1', memory_mb: 31 },
  ],
}

export const SERVER = {
  id: SERVER_ID,
  name: SERVER_NAME,
  host: SERVER_HOST,
  ssh_port: 22,
  is_local: true,
  schedule_hours: 168,
  created_at: daysAgo(160),
  last_audit_at: ago(20),
  health: { ...HEALTH },
  health_at: ago(0.05),
}

const finding = (
  check_id: string,
  code: string,
  severity: Finding['severity'],
  title: string,
  location: string,
  summary: string,
  fix: string,
  evidence: Record<string, unknown> = {},
): Finding => ({
  check_id,
  code,
  category: 'security',
  severity,
  title,
  location,
  summary,
  fix,
  evidence,
})

const FINDINGS: Finding[] = [
  finding(
    'server.package.openssh-server',
    'SF-SRV-503',
    'critical',
    'openssh-server: 1 security hole with a fix',
    SERVER_NAME,
    'The installed version has a known hole, and a fixed one is available (CVE-2024-6387).',
    'sudo apt update && sudo apt upgrade',
    { package: 'openssh-server', installed: '1:9.6p1-3ubuntu13', fixed: '1:9.6p1-3ubuntu13.3' },
  ),
  finding(
    'server.reboot_needed',
    'SF-SRV-501',
    'medium',
    'Reboot needed: a newer kernel is installed',
    SERVER_NAME,
    'The running kernel is older than the installed one, so its fixes aren’t active yet.',
    'Reboot the server at a quiet moment: sudo reboot',
  ),
  finding(
    'server.ssh_audit.kex',
    'SF-SRV-202',
    'medium',
    'SSH offers key exchange algorithms ssh-audit marks as weak',
    `${SERVER_HOST}:22`,
    'Old algorithms stay on offer, so a client could be talked into using one.',
    'Follow "SSH: strong algorithms only" under Harden your setup.',
  ),
  finding(
    'server.lynis.SSH-7408',
    'SF-SRV-702',
    'info',
    'Lynis suggests harder SSH settings',
    SERVER_NAME,
    'The hardening check would lower MaxAuthTries and turn off X11 forwarding.',
    'Set MaxAuthTries 3 and X11Forwarding no in /etc/ssh/sshd_config.',
  ),
]

const EXPECTED: Finding[] = [
  finding(
    'server.account.docker_group',
    'SF-SRV-304',
    'info',
    'User deploy is in the docker group',
    SERVER_NAME,
    'Anyone in that group can become root on this box.',
    'Keep only the people who need it in the group.',
  ),
]

const container = (id: string, name: string, image: string, memory: number | null): ContainerRow => ({
  id,
  name,
  image,
  running: true,
  restart_count: 0,
  oom_killed: false,
  privileged: false,
  network_host: false,
  pid_host: false,
  runs_as_root: false,
  memory_limit_mb: memory,
  docker_socket: false,
  host_root: false,
  log_rotation: true,
  cap_add: [],
})

const AUDIT_DATA: AuditData = {
  outside: true,
  inside: true,
  hardening_index: 74,
  aide_changes: { added: 0, removed: 0, changed: 3 },
  os: { pretty_name: 'Ubuntu 24.04.1 LTS', id: 'ubuntu', version_id: '24.04', end_of_life: '2029-05-31' },
  kernel: { running: '6.8.0-45-generic', newest: '6.8.0-48-generic', reboot_needed: true },
  firewall: 'Hetzner',
  open_ports: [22, 80, 443],
  new_ports: [],
  ports: [
    { port: 22, addresses: ['0.0.0.0'], scope: 'all', exposure: 'public', container: '' },
    { port: 80, addresses: ['0.0.0.0'], scope: 'all', exposure: 'public', container: 'secflash-web-1' },
    { port: 443, addresses: ['0.0.0.0'], scope: 'all', exposure: 'public', container: 'secflash-web-1' },
    { port: 5432, addresses: ['127.0.0.1'], scope: 'local', exposure: 'local', container: 'secflash-postgres-1' },
    { port: 8080, addresses: ['127.0.0.1'], scope: 'local', exposure: 'local', container: 'secflash-gatus-1' },
  ],
  ipv6: { checked: true, address: '2001:db8::24', only_ipv6: [] },
  docker_found: true,
  containers: [
    container('a1f3', 'secflash-web-1', 'caddy:2.8-alpine', 256),
    container('b2c4', 'secflash-api-1', 'secflash/api:0.9', 768),
    container('c3d5', 'secflash-worker-1', 'secflash/worker:0.9', 1024),
    container('d4e6', 'secflash-postgres-1', 'postgres:16-alpine', 768),
    container('e5f7', 'secflash-gatus-1', 'twinproduction/gatus:v5.12', 128),
  ],
  packages: {
    checked: true,
    fixable: 4,
    counts: { critical: 0, high: 1, medium: 2, low: 1 },
    known_exploited: 0,
    packages: 612,
    top: [
      {
        package: 'openssh-server',
        installed: '1:9.6p1-3ubuntu13',
        fixed: '1:9.6p1-3ubuntu13.3',
        worst: 'high',
        holes: 1,
        cves: ['CVE-2024-6387'],
        known_exploited: [],
      },
    ],
  },
  accounts: {
    readable: true,
    uid0_extra: [],
    empty_password: [],
    login_users: ['root', 'deploy'],
    admin_groups: { sudo: ['deploy'], docker: ['deploy'] },
    nopasswd: [],
    ssh_keys: [{ user: 'deploy', type: 'ED25519', fingerprint: 'SHA256:demo…(masked)' }],
  },
}

export const LATEST_AUDIT: Audit = {
  id: 41,
  server_id: SERVER_ID,
  kind: 'full',
  status: 'done',
  error: '',
  findings: FINDINGS,
  expected: EXPECTED,
  data: { ...AUDIT_DATA },
  created_at: ago(20.1),
  finished_at: ago(20),
}

export const serverUptime = () => ({
  available: true,
  known: true,
  healthy: true,
  uptime: { '24h': 1, '7d': 1, '30d': 0.9998 },
})

/** What Verify last saw on the box, per protection. */
const STATE: Record<string, [Protection['status'], string]> = {
  crowdsec: ['on', 'CrowdSec and its firewall bouncer are both running.'],
  fail2ban: ['not_used', 'CrowdSec is running here, and one of the two is enough.'],
  backups: ['on', 'The last backup finished 9 hours ago.'],
  diun: ['off', 'Diun isn’t running on this server.'],
  auto_patches: ['on', 'unattended-upgrades is installed, switched on and its daily timer is on.'],
  ufw: ['on', 'ufw is switched on and starts at boot.'],
  aide: ['off', 'AIDE isn’t installed on this server.'],
  ssh_keys_only: ['on', 'From the internet SSH only offers publickey.'],
  ssh_crypto: ['off', 'ssh-audit fails 2 offered: diffie-hellman-group14-sha256, ecdh-sha2-nistp256.'],
  ssh_wireguard: ['off', 'SSH still answers from the internet on port 22.'],
  ssh_tailscale: ['not_used', 'Not set up here, and one tunnel is enough.'],
  ssh_headscale: ['not_used', 'Not set up here, and one tunnel is enough.'],
  ssh_nebula: ['not_used', 'Not set up here, and one tunnel is enough.'],
}

export const protections = (): Protection[] =>
  PROTECTIONS.map((p) => {
    const [status, detail] = STATE[p.id] ?? ['unavailable', p.unavailable]
    const verifiable = !p.unavailable
    return {
      id: p.id,
      kind: p.kind,
      name: p.name,
      what: p.what,
      ram: p.ram,
      checks: [p.inside ? 'inside' : '', p.outside || p.alternative_to ? 'outside' : '']
        .filter(Boolean)
        .join(' and '),
      verifiable,
      steps: p.steps,
      test_steps: p.test_steps ?? [],
      docs: p.docs,
      alternative_to: p.alternative_to ?? '',
      status,
      detail,
      evidence: {},
      verified_at: verifiable ? ago(20) : null,
      verifying: false,
    }
  })

/** What the updates and backup watch last saw on the box. Diun is off there, so no newer images. */
export const serverWatch = (): Watch => ({
  checked_at: ago(2),
  error: '',
  timer_off: false,
  updates: {
    auto: 'on',
    last_run_at: ago(7),
    last_run_stale: false,
    pending_readable: true,
    pending_note: '',
    waiting: 2,
    packages: ['libssl3t64', 'openssl'],
    oldest_since: ago(26),
    waiting_too_long: false,
    reboot_needed: false,
    reboot_since: null,
    reboot_too_long: false,
  },
  backup: {
    last_ok: ago(9),
    known: true,
    old: false,
    missing: false,
    alert_hours: 36,
    choices: [
      { hours: 24, label: '24 hours' },
      { hours: 36, label: '36 hours' },
      { hours: 48, label: '2 days' },
      { hours: 72, label: '3 days' },
      { hours: 168, label: '7 days' },
      { hours: 0, label: 'Off' },
    ],
  },
  restore_test: { at: daysAgo(34), user_id: 1 },
  images: [],
})
