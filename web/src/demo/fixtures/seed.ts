// The shape every demo finding is written in, and the small helpers the three seed files share.
// A seed says what was found and in which reports it came and went (by the keys in scan-plan), and
// demo/fixtures/findings turns that into the finding, its timeline and its status.
// Uses: nothing. Used by: demo/fixtures (seeds-shop, seeds-docs, seeds-api, findings, threats).
export type SeedSeverity = 'critical' | 'medium' | 'info'

export interface Seed {
  id: number
  app: number
  /** The real SF code of this check_id (core/codes). */
  code: string
  check_id: string
  source: string
  category: string
  severity: SeedSeverity
  title: string
  location: string
  summary: string
  evidence?: Record<string, unknown>
  fix?: string
  /** The report that first saw it. */
  first: string
  /** The report that no longer saw it, or the re-check that confirmed the fix. */
  fixed?: string
  /** The later report that saw it again. */
  back?: string
  /** A person's decision, in the report it followed. */
  marked?: { status: 'ignored' | 'expected'; at: string; reason?: string }
}

/** The evidence of a Lighthouse audit seen on the given devices. */
export function audit(savings_ms: number, detail: string, devices: string[]) {
  const one = { savings_ms, detail, strategy: devices[0] }
  return {
    ...one,
    devices,
    per_device: Object.fromEntries(devices.map((d) => [d, { ...one, strategy: d }])),
  }
}

/** The evidence of a measured lab metric on each device that missed its target. */
export function vital(good: number, poor: number, values: Record<string, number>) {
  const devices = Object.keys(values)
  const row = (d: string) => ({ value: values[d], good, poor, strategy: d })
  return {
    ...row(devices[0]),
    devices,
    per_device: Object.fromEntries(devices.map((d) => [d, row(d)])),
  }
}

/** The evidence of a code scan's vulnerable package. */
export function dependency(
  ecosystem: string,
  lockfile: string,
  pkg: string,
  version: string,
  fixed_in: string,
  advisory: string,
  cve: string,
  epss: [number, number],
  highest_cvss: number,
) {
  return {
    package: pkg,
    version,
    ecosystem,
    lockfile,
    ids: [advisory],
    highest_cvss,
    fixed_in,
    epss_percent: epss[0],
    epss_percentile: epss[1],
    epss_cve: cve,
    links: [`https://osv.dev/vulnerability/${advisory}`],
  }
}
