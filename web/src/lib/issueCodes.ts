// The SF code catalogue in the dashboard: read from issueCodes.json, which core/codes/export.py
// writes from core/codes (the single source; tests/test_codes_export.py fails when it drifts).
// Gives one code's title and sentence for the code chips' tooltips, its full guide for the code
// panel (why, steps, stack examples, false-alarm note, references), the docs link per code and per
// range, the groups for the "Issue codes" docs page, and the OWASP Top 10 table (edition, the ten
// categories with their owasp.org pages) behind the OWASP chips, filter and docs section, and the
// MITRE ATT&CK techniques the codes are labelled with (ID, name, attack.mitre.org page), and the
// NIST SP 800-53 controls and CWEs in use (id and name) behind the CWE and NIST chips.
// Uses: ./issueCodes.json. Used by: report (Codes, GroupPanel, ReportBottom), components/codes,
// pages/issues, pages/docs (IssueCodesArticle, content/issueCodes, content/reference).
import data from './issueCodes.json'

export interface IssueCode {
  code: string
  name: string
  group: string
  group_name: string
  subgroup: number
  subgroup_name: string
  meaning: string
  why: string
  steps: string[]
  /** The fix as one config or code sample, when we wrote one. */
  snippet: CodeSnippet | null
  /** The same fix for each stack it applies to (nginx, Caddy, vercel.json...). */
  examples: CodeSnippet[]
  /** When this finding might not be a real problem (empty when we didn't write one). */
  false_alarm: string
  /** Further reading: OWASP, MDN, RFCs, the scanner's own rule page. */
  refs: { label: string; url: string }[]
  same_as: string
  /** OWASP Top 10 category ids ("A05"); empty when none honestly fits. */
  owasp: string[]
  cwe: number[]
  /** Why a Security or Exposure code has no OWASP category (empty otherwise). */
  owasp_none: string
  /** MITRE ATT&CK technique ids ("T1098.004"); empty when none honestly fits. */
  attack: string[]
  /** NIST SP 800-53 Rev. 5 control ids ("SC-8(1)"); empty when none honestly fits. */
  nist: string[]
}

export interface NistControl {
  id: string
  name: string
  /** The control family ("System and Communications Protection"). */
  family: string
}

export interface CweEntry {
  id: number
  name: string
  /** Its page on cwe.mitre.org. */
  url: string
}

export interface CodeSnippet {
  /** The stack or file it is for, e.g. "nginx" or "DNS TXT · _dmarc". */
  lang: string
  code: string
}

export interface OwaspCategory {
  id: string
  name: string
  url: string
  /** What the category means, in one plain sentence. */
  about: string
}

export interface AttackTechnique {
  id: string
  name: string
  /** Its page on attack.mitre.org. */
  url: string
}

export interface CodeGroup {
  key: string
  code: string
  name: string
  subgroups: { number: number; name: string }[]
}

export const ISSUE_CODES: IssueCode[] = data.codes
export const CODE_GROUPS: CodeGroup[] = data.groups

/** "2025", and "OWASP Top 10:2025" the way OWASP writes it. */
export const OWASP_EDITION: string = data.owasp.edition
export const OWASP_TITLE: string = data.owasp.title
export const OWASP_CATEGORIES: OwaspCategory[] = data.owasp.categories

/** "MITRE ATT&CK", and the release the IDs and names were checked against. */
export const ATTACK_TITLE: string = data.attack.title
export const ATTACK_VERSION: string = data.attack.version
export const ATTACK_TECHNIQUES: AttackTechnique[] = data.attack.techniques

/** "NIST SP 800-53 Rev. 5" and its release; "MITRE CWE" and its version. */
export const NIST_TITLE: string = data.nist.title
export const NIST_VERSION: string = data.nist.version
export const NIST_CONTROLS: NistControl[] = data.nist.controls
export const CWE_TITLE: string = data.cwe.title
export const CWE_VERSION: string = data.cwe.version
export const CWE_ENTRIES: CweEntry[] = data.cwe.weaknesses

const BY_CODE = new Map(ISSUE_CODES.map((c) => [c.code, c]))
const BY_TECHNIQUE = new Map(ATTACK_TECHNIQUES.map((t) => [t.id, t]))
const BY_OWASP = new Map(OWASP_CATEGORIES.map((c) => [c.id, c]))
const BY_NIST = new Map(NIST_CONTROLS.map((c) => [c.id, c]))
const BY_CWE = new Map(CWE_ENTRIES.map((c) => [c.id, c]))

export function codeInfo(code: string): IssueCode | undefined {
  return BY_CODE.get(code)
}

export function owaspInfo(id: string): OwaspCategory | undefined {
  return BY_OWASP.get(id.toUpperCase())
}

export function attackInfo(id: string): AttackTechnique | undefined {
  return BY_TECHNIQUE.get(id)
}

export function nistInfo(id: string): NistControl | undefined {
  return BY_NIST.get(id)
}

export function cweInfo(id: number): CweEntry | undefined {
  return BY_CWE.get(id)
}

/** "A05:2025 Injection". */
export function owaspLabel(c: OwaspCategory): string {
  return `${c.id}:${OWASP_EDITION} ${c.name}`
}

/** The codes labelled with one OWASP category, in catalogue order. */
export function codesInOwasp(id: string): IssueCode[] {
  return ISSUE_CODES.filter((c) => c.owasp.includes(id))
}

export const ISSUE_CODES_PAGE = '/docs/issue-codes'

/** The docs anchor of one code: /docs/issue-codes#SF-SEC-307. */
export function codeHref(code: string): string {
  return `${ISSUE_CODES_PAGE}#${code}`
}

/** The anchor id of a subgroup's section on the docs page ("range-SEC-300"). */
export function rangeId(group: string, number: number): string {
  return `range-${group}-${number}`
}

/** "SF-SEC-300–399". */
export function rangeLabel(group: string, number: number): string {
  const pad = (n: number) => String(n).padStart(3, '0')
  return `SF-${group}-${pad(number)}–${pad(number + 99)}`
}
