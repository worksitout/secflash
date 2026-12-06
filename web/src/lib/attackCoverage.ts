// What SecFlash watches across MITRE ATT&CK. COVERAGE holds, per technique, the real ATT&CK ID and
// what we watch, using what and how often. `live` is true only when that check exists today: server
// audit, the host watch on the local box, exposure and repo checks, uptime, and the Hetzner,
// DigitalOcean and Cloudflare checks. Everything else is planned and shows as Planned, never as
// Watching. TRACKED is the same story as plain rows. A technique with no entry is Can't see.
// Uses: lib/attackMatrix. Used by: pages/monitoring (Coverage, rows), its tests.
import { ATTACK_TACTICS, type AttackTactic } from './attackMatrix'

export type CoverageLevel = 'watching' | 'partly'
export type CellState = CoverageLevel | 'planned' | 'cant-see' | 'hit'

export interface CoverageEntry {
  id: string
  level: CoverageLevel
  /** True only when the check is built today. */
  live: boolean
  signal: string
  source: string
  every: string
}

const AUDIT = 'Each server audit'
const LOCAL = 'Server audit, local box'
const HOST = 'Host watch'
const FIVE = '5 min'
const WATCH = 'Host watch, local box'
const WATCH_EVERY = 'Every 5 min'
const LOGS = 'Log watch, local box'
const GATUS = 'Uptime (Gatus)'
const UP_EVERY = 'Every 1 to 5 min'
const SENT = 'Far more bytes sent than in the last 14 days. Not where they went.'

const entry =
  (live: boolean) =>
  (level: CoverageLevel, id: string, signal: string, source: string, every: string) => ({
    id,
    level,
    live,
    signal,
    source,
    every,
  })
const built = entry(true)
const planned = entry(false)

export const COVERAGE: Record<string, CoverageEntry> = {
  'Active Scanning': planned(
    'watching',
    'T1595',
    'Scanner bursts in web logs, and what scanners would see of you.',
    'Log watch, attack surface',
    FIVE,
  ),
  'Search Open Technical Databases': built(
    'partly',
    'T1596',
    'What certificate logs and Shodan already show about you.',
    'Attack surface check',
    'Each attack surface report',
  ),
  'Acquire Infrastructure': built(
    'partly',
    'T1583.001',
    'Look-alike domains that are registered.',
    'Lookalike domains check (dnstwist)',
    'Each look-alike report',
  ),
  'Exploit Public-Facing Application': planned(
    'watching',
    'T1190',
    'SQL, XSS, command and path injection attempts, plus known holes in what you run.',
    'Log watch, Threats, known-exploited check (by hand)',
    FIVE,
  ),
  'External Remote Services': built(
    'partly',
    'T1133',
    'Open SSH and admin ports, and new listening ports on the local box.',
    'Server audit, host watch',
    'Each server audit, every 5 min on the local box',
  ),
  'Valid Accounts': built(
    'watching',
    'T1078',
    'SSH logins from a new address, and root logins from one.',
    LOGS,
    WATCH_EVERY,
  ),
  'Supply Chain Compromise': built(
    'partly',
    'T1195',
    'Known-bad and malicious packages in your dependencies.',
    'Code scan, OSV',
    'Each new commit, 10 min poll',
  ),
  'Content Injection': planned(
    'partly',
    'T1659',
    'New third-party scripts on your pages.',
    'Outside watch',
    '1 hour',
  ),
  'Drive-by Compromise': planned(
    'partly',
    'T1189',
    'Scripts on your pages changing.',
    'Outside watch',
    '1 hour',
  ),
  'Deploy Container': planned('watching', 'T1610', 'New containers on the box.', HOST, FIVE),
  'Container Administration Command': built(
    'partly',
    'T1609',
    'Containers that can reach the Docker socket.',
    LOCAL,
    AUDIT,
  ),
  'Scheduled Task/Job': built(
    'watching',
    'T1053',
    'New and changed cron files and systemd timers.',
    WATCH,
    WATCH_EVERY,
  ),
  'Poisoned Pipeline Execution': planned(
    'watching',
    'T1677',
    'Edits to GitHub Actions workflows.',
    'Repo review',
    'Each push',
  ),
  'Account Manipulation': built(
    'watching',
    'T1098.004',
    'New SSH keys, changed accounts and new members of admin groups.',
    WATCH,
    WATCH_EVERY,
  ),
  'Create Account': built(
    'watching',
    'T1136.001',
    'New accounts, and any account that gets root’s user ID.',
    WATCH,
    WATCH_EVERY,
  ),
  'Create or Modify System Process': built(
    'watching',
    'T1543.002',
    'New, changed and switched-on systemd units.',
    WATCH,
    WATCH_EVERY,
  ),
  'Boot or Logon Initialization Scripts': planned(
    'watching',
    'T1037.004',
    'RC script changes.',
    HOST,
    FIVE,
  ),
  'Modify Authentication Process': built(
    'watching',
    'T1556.003',
    'New and changed PAM files.',
    WATCH,
    WATCH_EVERY,
  ),
  'Hijack Execution Flow': built(
    'watching',
    'T1574.006',
    'Libraries added to ld.so.preload.',
    WATCH,
    WATCH_EVERY,
  ),
  'Server Software Component': planned(
    'partly',
    'T1505.003',
    'New script files in web roots.',
    HOST,
    FIVE,
  ),
  'Compromise Host Software Binary': built(
    'watching',
    'T1554',
    'Changed system programs.',
    'AIDE, inside checks on the local box',
    AUDIT,
  ),
  'Abuse Elevation Control Mechanism': built(
    'partly',
    'T1548.003',
    'Accounts that can become root with no password, and new or changed sudo rules.',
    'Server audit and host watch, local box',
    'Each server audit, every 5 min for sudo rules',
  ),
  'Escape to Host': built(
    'partly',
    'T1611',
    'Privileged containers and Docker socket mounts.',
    LOCAL,
    AUDIT,
  ),
  'Exploitation for Privilege Escalation': built(
    'partly',
    'T1068',
    'Known holes with a fix in your server packages. Never an unknown kernel exploit.',
    'Server audit, Trivy',
    AUDIT,
  ),
  'Indicator Removal': built(
    'partly',
    'T1070',
    'auth.log, wtmp or btmp getting shorter with no rotated copy. Not gaps inside a log.',
    LOGS,
    WATCH_EVERY,
  ),
  Rootkit: built(
    'partly',
    'T1014',
    'Changed system programs and Lynis checks.',
    'AIDE and Lynis, inside checks on the local box',
    AUDIT,
  ),
  'Build Image on Host': planned('partly', 'T1612', 'New images on the box.', HOST, FIVE),
  'Disable or Modify System Firewall': planned(
    'watching',
    'T1686',
    'ufw rule changes.',
    HOST,
    FIVE,
  ),
  'Disable or Modify Tools': planned(
    'watching',
    'T1685',
    'CrowdSec or host-audit stopped, heartbeat quiet.',
    HOST,
    FIVE,
  ),
  'Modify Cloud Compute Infrastructure': built(
    'partly',
    'T1578',
    'Hetzner and DigitalOcean servers with no firewall, and firewalls open to everyone.',
    'Hosting firewall check',
    'Daily',
  ),
  'Prevent Command History Logging': planned(
    'partly',
    'T1690',
    'History pointed at /dev/null.',
    HOST,
    FIVE,
  ),
  'Weaken Encryption': built(
    'partly',
    'T1600',
    'Weak SSH algorithms and Cloudflare SSL settings.',
    'Server audit, Cloudflare check',
    'Each server audit, daily for Cloudflare',
  ),
  'Downgrade Attack': built(
    'partly',
    'T1689',
    'Cloudflare still allowing TLS 1.0 or 1.1.',
    'Cloudflare check',
    'Daily',
  ),
  'Brute Force': built(
    'watching',
    'T1110',
    'Bursts of failed SSH logins, many user names from one address, a login after failed tries.',
    LOGS,
    WATCH_EVERY,
  ),
  'Unsecured Credentials': built(
    'watching',
    'T1552',
    'Keys in code, on pages and in exposed .env files.',
    'Betterleaks, gitleaks rules, exposed files and exposure checks',
    'Each new commit for code, each report for pages',
  ),
  'Adversary-in-the-Middle': planned(
    'partly',
    'T1557',
    'Certificates issued for your domain.',
    'Outside watch',
    '1 hour',
  ),
  'Network Service Discovery': planned(
    'partly',
    'T1046',
    'Port scans from the box itself.',
    HOST,
    FIVE,
  ),
  'Cloud Infrastructure Discovery': planned(
    'partly',
    'T1580',
    'Only what cloud audit logs would add later.',
    'Cloud watch',
    '1 hour',
  ),
  'Remote Services': built(
    'partly',
    'T1021',
    'New SSH connections from the box that stay open.',
    WATCH,
    WATCH_EVERY,
  ),
  'Application Layer Protocol': built(
    'partly',
    'T1071',
    'New outbound connections that stay open, by address and port. Never what is sent.',
    WATCH,
    WATCH_EVERY,
  ),
  'Non-Standard Port': planned('watching', 'T1571', 'Outbound on odd ports.', HOST, FIVE),
  'Ingress Tool Transfer': built(
    'partly',
    'T1105',
    'Known malware in the folders you watch on the local box (ReversingLabs rules).',
    'Malware watch, local box',
    'New files within 5 min, every file nightly',
  ),
  'Exfiltration Over C2 Channel': built('partly', 'T1041', SENT, WATCH, WATCH_EVERY),
  'Exfiltration Over Web Service': built('partly', 'T1567', SENT, WATCH, WATCH_EVERY),
  Defacement: planned(
    'watching',
    'T1491.002',
    'Home page changed with no deploy.',
    'Outside watch',
    '1 hour',
  ),
  'Resource Hijacking': built(
    'watching',
    'T1496.001',
    'A process pinning the CPU that wasn’t seen doing that before.',
    WATCH,
    WATCH_EVERY,
  ),
  'Service Stop': built(
    'watching',
    'T1489',
    'Apps and servers that stop answering.',
    GATUS,
    UP_EVERY,
  ),
  'Endpoint Denial of Service': built(
    'partly',
    'T1499',
    'Failing responses. Not the cause.',
    GATUS,
    UP_EVERY,
  ),
  'Network Denial of Service': built(
    'partly',
    'T1498',
    'Outages only. Not the cause.',
    GATUS,
    UP_EVERY,
  ),
  'Data Encrypted for Impact': planned('partly', 'T1486', 'Disk suddenly rewritten.', HOST, FIVE),
}

export interface TrackedRow {
  name: string
  examples: string
  every: string
  reads: string
  live: boolean
}

const row = (live: boolean, name: string, examples: string, every: string, reads: string) => ({
  name,
  examples,
  every,
  reads,
  live,
})

export const TRACKED: TrackedRow[] = [
  row(true, 'Accounts and SSH keys', 'New SSH keys, extra root accounts', AUDIT, 'Host files'),
  row(true, 'Containers', 'Privileged, Docker socket, host mounts', AUDIT, "Docker's files"),
  row(true, 'Open ports', 'About 1,100 from outside, new ones', AUDIT, 'From outside'),
  row(true, 'Unpatched packages', 'Holes with a fix, known exploited', AUDIT, 'dpkg status, Trivy'),
  row(true, 'System files', 'Changed programs, hardening score', AUDIT, 'AIDE, Lynis'),
  row(true, 'Exposed secrets', 'Keys in code, on pages, .env files', 'Each report', 'Code, pages'),
  row(true, 'Uptime', 'Apps and servers answering', UP_EVERY, 'Gatus'),
  row(
    true,
    'Hosting settings',
    'Hetzner and DigitalOcean firewalls, Cloudflare SSL',
    'Daily',
    'Your read-only keys',
  ),
  row(
    true,
    'Accounts and access',
    'New SSH keys, accounts, sudo rules, PAM files',
    WATCH_EVERY,
    'Host files, local box',
  ),
  row(
    true,
    'Things that run by themselves',
    'Cron files, systemd units and timers, ld.so.preload',
    WATCH_EVERY,
    'Host files, local box',
  ),
  row(
    true,
    'Listening ports',
    'New ports other machines can reach',
    WATCH_EVERY,
    '/proc/net, local box',
  ),
  row(
    true,
    'Logins',
    'Failed bursts, a new address, root, a login after failed tries',
    WATCH_EVERY,
    'auth.log, wtmp, btmp, local box',
  ),
  row(true, 'Processes', 'A process pinning the CPU', WATCH_EVERY, '/proc, local box'),
  row(
    true,
    'Network',
    'Outbound connections that stay open, bytes sent',
    WATCH_EVERY,
    '/proc/net, local box',
  ),
  row(false, 'Startup scripts', 'RC script changes', FIVE, 'Host files'),
  row(
    false,
    'Injection attempts',
    'SQL, XSS, command, path traversal',
    FIVE,
    'Web, container logs',
  ),
  row(false, 'Website', 'Page changes, scripts, certificates, DNS', '1 hour', 'Plain HTTP'),
  row(false, 'New threats', 'New CVEs, exploited list, bad packages', '1 hour', 'OSV, CVE, KEV'),
  row(false, 'Hosting account changes', 'What moved since the last look', '1 hour', 'Your keys'),
  row(false, 'Repo updates', 'Secrets, debug on, workflow edits', 'Each push', 'GitHub webhook'),
  row(false, 'Wider scan', 'Subdomains, look-alikes, common ports', 'Daily', 'From outside'),
]

export const STATE_LABEL: Record<CellState, string> = {
  watching: 'Watching',
  partly: 'Partly',
  planned: 'Planned',
  'cant-see': "Can't see",
  hit: 'Hit',
}

/** The state a technique shows. A check that isn't built can't have a hit, so Planned wins. */
export function cellState(name: string, hits: ReadonlySet<string> = new Set()): CellState {
  const e = COVERAGE[name]
  if (!e) return 'cant-see'
  if (!e.live) return 'planned'
  return hits.has(name) ? 'hit' : e.level
}

/** Each technique once: several sit under more than one tactic. */
export function distinctTechniques(): string[] {
  return [...new Set(ATTACK_TACTICS.flatMap((t) => t.techniques))]
}

function tally(names: string[], hits: ReadonlySet<string>) {
  const counts = { watching: 0, partly: 0, planned: 0, cantSee: 0, hit: 0 }
  for (const name of names) {
    const e = COVERAGE[name]
    if (!e) counts.cantSee += 1
    else if (!e.live) counts.planned += 1
    else {
      counts[e.level] += 1
      if (hits.has(name)) counts.hit += 1
    }
  }
  return counts
}

export function coverageCounts(hits: ReadonlySet<string> = new Set()) {
  const counts = tally(distinctTechniques(), hits)
  return { ...counts, live: counts.watching + counts.partly }
}

/** One tactic's counts. `seen` is what's live: a plan isn't coverage. */
export function tacticSummary(tactic: AttackTactic, hits: ReadonlySet<string> = new Set()) {
  const s = tally(tactic.techniques, hits)
  return { ...s, seen: s.watching + s.partly, total: tactic.techniques.length }
}

/** The technique's page on attack.mitre.org ("T1098.004" lives at /techniques/T1098/004/). */
export function attackUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`
}

export function tacticUrl(id: string): string {
  return `https://attack.mitre.org/tactics/${id}/`
}
