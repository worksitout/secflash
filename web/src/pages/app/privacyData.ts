// Shapes the latest page visit for the Security page's Privacy and scripts section: third parties merged across pages
// (outside the EU first), third-party scripts by company, unique cookies, country names.
// Uses: lib/results. Used by: PrivacySection, PrivacyTables and their tests.
import type { DataFlow, PageCookie, PageScript, PageVisitData, StoredItem } from '@/lib/results'

const countryNames = (() => {
  try {
    return new Intl.DisplayNames(['en'], { type: 'region' })
  } catch {
    return null
  }
})()

export function countryName(code: string | null): string {
  if (!code) return 'Unknown'
  return countryNames?.of(code) ?? code
}

/** One row per third party across all visited pages (requests added up). */
export function mergeFlows(data: PageVisitData | undefined): DataFlow[] {
  const byHost = new Map<string, DataFlow>()
  for (const page of data?.pages ?? []) {
    for (const f of page.data_flow ?? []) {
      const seen = byHost.get(f.host)
      byHost.set(f.host, seen ? { ...seen, requests: seen.requests + f.requests } : { ...f })
    }
  }
  // Outside the EU first, then by company.
  return [...byHost.values()].sort(
    (a, b) =>
      Number(a.in_eu !== false) - Number(b.in_eu !== false) ||
      (a.company || a.host).localeCompare(b.company || b.host),
  )
}

export interface CompanyGroup {
  company: string
  category: string
  scripts: number
  bytes: number
  hosts: string[]
}

/** Third-party scripts of all visited pages, one row per company (unknown owners together). */
export function groupByCompany(data: PageVisitData | undefined): CompanyGroup[] {
  const seen = new Set<string>()
  const groups = new Map<string, CompanyGroup & { hostSet: Set<string> }>()
  for (const page of data?.pages ?? []) {
    for (const s of page.scripts as PageScript[]) {
      if (!s.third_party || seen.has(s.url)) continue
      seen.add(s.url)
      const company = s.owner || 'Unknown owner'
      const g = groups.get(company) ?? {
        company,
        category: s.category || '',
        scripts: 0,
        bytes: 0,
        hosts: [],
        hostSet: new Set<string>(),
      }
      g.scripts += 1
      g.bytes += s.bytes
      g.hostSet.add(s.host)
      groups.set(company, g)
    }
  }
  return [...groups.values()]
    .map(({ hostSet, ...g }) => ({ ...g, hosts: [...hostSet].sort() }))
    .sort((a, b) => b.bytes - a.bytes)
}

export function uniqueCookies(data: PageVisitData | undefined): PageCookie[] {
  const seen = new Set<string>()
  const out: PageCookie[] = []
  for (const page of data?.pages ?? []) {
    for (const c of page.cookies) {
      const key = `${c.name}|${c.domain}|${c.path ?? ''}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push(c)
    }
  }
  return out.sort(
    (a, b) => Number(a.third_party) - Number(b.third_party) || a.name.localeCompare(b.name),
  )
}

/** Browser storage keys of every visited page, with the page they were seen on. */
export function storageOf(data: PageVisitData | undefined): (StoredItem & { page: string })[] {
  return (data?.pages ?? []).flatMap((p) => (p.storage ?? []).map((s) => ({ ...s, page: p.url })))
}

export const KIND_LABEL: Record<StoredItem['kind'], string> = {
  jwt: 'Login token (JWT)',
  token: 'Token or key',
  email: 'Email address',
  other: 'Other',
}
