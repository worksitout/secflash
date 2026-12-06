// The Security page's sections, in the report's Security subgroups: Headers and TLS, Firewall and
// hosting, Attack tests, Privacy and scripts, Code. Which section a security issue belongs to comes
// from its SF code (SF-SEC-1xx/2xx headers and TLS, 3xx firewall, 6xx attack tests, 7xx, 8xx and
// 9xx code: the repo, its workflows, the store rules),
// the site content watch's issues (SF-DET-6xx) sit under Firewall and hosting by their check,
// else from the check that found it (an uploaded mobile build's issues, SF-EXP-6xx, file under
// Code by their check). Privacy and scripts takes the privacy issues plus what the
// page visit and its JS checks found; Code the code issues; look-alike domains live on Email and
// domain. Old /privacy-scripts and /code links land on these section anchors (App.tsx).
// Uses: src/api/types. Used by: SecurityPage, App.tsx (the redirects), lib/commandItems.
import type { Finding } from '@/api/types'

export type SectionId = 'headers-tls' | 'firewall' | 'attack-tests' | 'privacy-scripts' | 'code'

/** [anchor id, heading, short label for the jump list]. */
export const SECURITY_SECTIONS: [SectionId, string, string][] = [
  ['headers-tls', 'Headers and TLS', 'Headers and TLS'],
  ['firewall', 'Firewall and hosting', 'Firewall'],
  ['attack-tests', 'Attack tests', 'Attack tests'],
  ['privacy-scripts', 'Privacy and scripts', 'Privacy and scripts'],
  ['code', 'Code', 'Code'],
]

/** Anchors inside Privacy and scripts that old /privacy-scripts#... links still reach. */
export const PRIVACY_ANCHORS = ['data-flow', 'scripts', 'cookies']

/** Security-category issues the page shows under Privacy and scripts or on Email and domain. */
export function shownElsewhere(f: Finding): boolean {
  return (
    f.source === 'page_visit' || f.source === 'js_checks' || f.check_id.startsWith('lookalike.')
  )
}

const BY_SOURCE: Record<string, SectionId> = {
  headers: 'headers-tls',
  tls: 'headers-tls',
  waf_present: 'firewall',
  attack_surface: 'firewall',
  exposed: 'firewall',
  admin_panels: 'firewall',
  site_watch: 'firewall',
  cors: 'headers-tls',
  zap_baseline: 'attack-tests',
  zap_full: 'attack-tests',
  api_test: 'attack-tests',
  kev_check: 'attack-tests',
  code_scan: 'code',
  build_check: 'code',
}

/** The section of a security-category issue that stays on this page (not shownElsewhere). */
export function sectionOf(f: Pick<Finding, 'code' | 'source'>): SectionId {
  const m = /^SF-SEC-(\d)\d\d$/.exec(f.code ?? '')
  const hundred = m ? Number(m[1]) : 0
  if (hundred === 1 || hundred === 2) return 'headers-tls'
  if (hundred === 3) return 'firewall'
  if (hundred === 4 || hundred === 5) return 'privacy-scripts'
  if (hundred === 6) return 'attack-tests'
  if (hundred === 7 || hundred === 8 || hundred === 9) return 'code'
  return BY_SOURCE[f.source] ?? 'headers-tls'
}
