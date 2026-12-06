// The shapes inside a server's health reading and a server audit's data (JSON columns, so the API
// schema can't type them). Written by worker/jobs/server (machine, ports, packages).
// Uses: nothing. Used by: AuditCard, MachineHealthCard, ServerInventory, InventoryParts.

export type HealthReading = {
  memory?: { total_mb: number; available_mb: number; used_pct: number } | null
  swap?: { total_mb: number; used_pct: number } | null
  load?: { one: number; five: number; fifteen: number; cpus: number } | null
  oom_kills?: number | null
  uptime_seconds?: number | null
  disks?: { mount: string; total_gb: number; used_pct: number }[]
  containers?: { name: string; memory_mb: number }[]
  error?: string
}

export type PortRow = {
  port: number
  addresses: string[]
  scope: string
  exposure: 'public' | 'firewalled' | 'local' | 'private' | 'unknown'
  container: string
}

export type ContainerRow = {
  id: string
  name: string
  image: string
  running: boolean
  restart_count: number
  oom_killed: boolean
  privileged: boolean
  network_host: boolean
  pid_host: boolean
  runs_as_root: boolean
  memory_limit_mb: number | null
  docker_socket: boolean
  host_root: boolean
  log_rotation: boolean
  cap_add: string[]
}

export type PackageRow = {
  package: string
  installed: string
  fixed: string
  worst: string
  holes: number
  cves: string[]
  known_exploited: string[]
}

export type PackagesData =
  | { checked: false; reason: string }
  | {
      checked: true
      fixable: number
      counts: Record<'critical' | 'high' | 'medium' | 'low', number>
      known_exploited: number
      packages: number
      top: PackageRow[]
    }

export type AccountsData = {
  readable?: boolean
  uid0_extra?: string[]
  empty_password?: string[]
  login_users?: string[]
  admin_groups?: Record<string, string[]>
  nopasswd?: string[]
  ssh_keys?: { user: string; type: string; fingerprint: string }[]
}

export type AuditData = {
  outside?: boolean
  outside_skipped?: string
  inside?: boolean
  inside_error?: string
  hardening_index?: number | null
  lynis_error?: string
  aide_baseline?: boolean
  aide_error?: string
  aide_changes?: { added: number; removed: number; changed: number }
  os?: { pretty_name?: string; id?: string; version_id?: string; end_of_life?: string | null }
  kernel?: { running?: string; newest?: string; reboot_needed?: boolean | null }
  ports?: PortRow[]
  firewall?: string
  open_ports?: number[]
  new_ports?: number[]
  ipv6?: { checked: boolean; reason?: string; address?: string; only_ipv6?: number[] }
  containers?: ContainerRow[]
  docker_found?: boolean
  packages?: PackagesData
  accounts?: AccountsData
  inventory_error?: string
  inventory_errors?: string[]
}
