// Typed views of the raw check results (GET /api/apps/:id/results, one row per source).
// The shapes mirror what the worker jobs save (tls, email_dns, page_visit, js_checks, code_scan,
// lookalike).
// Uses: src/api/types, ./sbomText. Used by: the app pages (Uptime, Email and domain, Security...).
import type { CheckResult } from '@/api/types'
import type { SbomCounts } from './sbomText'

/** The last look of the site content watch (one row per app, kept up to date in place). */
export interface SiteWatchData {
  pages?: number
  unread?: number
  /** ok: compared and not on it; listed; unread: couldn't be compared; none: no list set up. */
  list?: 'ok' | 'listed' | 'unread' | 'none'
}

export interface TlsData {
  certificate?: {
    ok: boolean | null // null: couldn't connect, so the certificate wasn't checked
    error?: string
    not_after?: string
    issuer?: string
    protocol?: string
  }
  domain?: { ok: boolean; domain?: string; expires?: string; error?: string }
}

export interface EmailDnsData {
  domain?: string
  skipped?: string
  mx?: string[]
  spf?: string[]
  spf_lookups?: number
  dkim_selectors_found?: string[]
  dmarc?: string[]
  dmarc_policy?: string
  mta_sts?: boolean
  verdict?: 'can' | 'cannot'
  verdict_text?: string
}

export interface PageScript {
  url: string
  type?: string
  host: string
  third_party: boolean
  owner: string
  category?: string
  bytes: number
  in_main_frame?: boolean
}
export interface PageCookie {
  name: string
  domain: string
  path?: string
  expires?: number
  secure: boolean
  httpOnly: boolean
  sameSite?: string
  third_party: boolean
  owner: string
  /** From the Open Cookie Database, when it knows the name: the product and what it is for. */
  product?: string
  used_for?: string
}
export interface VisitedPage {
  url: string
  final_url: string
  status: number | null
  load_ms?: number
  scripts: PageScript[]
  cookies: PageCookie[]
  third_party_hosts: string[]
  requests: number
  /** What the page kept in browser storage: key names and the kind of data, never values. */
  storage?: StoredItem[]
  /** Each third party the page talked to, with its server's country. */
  data_flow?: DataFlow[]
}
export interface StoredItem {
  area: 'local' | 'session'
  key: string
  kind: 'jwt' | 'token' | 'email' | 'other'
}
export interface DataFlow {
  host: string
  owner: string
  company: string
  category: string
  country: string | null
  in_eu: boolean | null
  /** The network that owns the server's address (DB-IP's ASN data), when known. */
  network?: string | null
  requests: number
}
export interface PageVisitData {
  pages?: VisitedPage[]
  js_files?: { url: string; sha256: string; page: string }[]
  errors?: string[]
}

/** The look-alike domain check: how many registered variants, of how many checked. */
export interface LookalikeData {
  domain?: string
  lookalikes?: number
  checked?: number
  total?: number
  partial?: boolean
}

export interface CodeScanData {
  commit?: string
  /** The SBOM this scan made (null when trivy didn't run); stored false when it was too big. */
  sbom?: (SbomCounts & { stored: boolean }) | null
}

export interface JsChecksData {
  files_scanned?: number
  libraries?: { library: string; version: string; cves: string[]; issues: string[] }[]
}

/** The saved data of one source, typed by the caller, or undefined when it never ran. */
/** One check's latest result, typed. */
export interface Result<T> {
  data: T
  at: string
}

export function resultOf<T>(
  results: CheckResult[] | undefined,
  source: string,
): Result<T> | undefined {
  const row = results?.find((r) => r.source === source)
  return row ? { data: row.data as T, at: row.at } : undefined
}

export function daysUntil(iso: string | undefined, now = Date.now()): number | null {
  if (!iso) return null
  const t = new Date(iso).getTime()
  return Number.isNaN(t) ? null : Math.floor((t - now) / 86_400_000)
}
