// Tests for the Privacy and scripts page helpers: third parties merged across pages with requests
// added up and non-EU ones first; country codes shown as names; two issue lists merged worst first.
// Uses: vitest, privacyData, PrivacySection. Used by: `pnpm test`.
import type { Finding } from '@/api/types'
import type { PageVisitData } from '@/lib/results'
import { countryName, mergeFlows } from './privacyData'
import { mergeIssues } from './PrivacySection'

const flow = (host: string, country: string | null, inEu: boolean | null, requests: number) => ({
  host,
  owner: '',
  company: host.split('.')[1] ?? host,
  category: '',
  country,
  in_eu: inEu,
  requests,
})

describe('Privacy', () => {
  it('merges third parties across pages, outside the EU first', () => {
    const data = {
      pages: [
        { data_flow: [flow('cdn.alpha.de', 'DE', true, 2), flow('x.zeta.com', 'US', false, 1)] },
        { data_flow: [flow('x.zeta.com', 'US', false, 3)] },
      ],
    } as unknown as PageVisitData
    const merged = mergeFlows(data)
    expect(merged.map((f) => [f.host, f.requests])).toEqual([
      ['x.zeta.com', 4],
      ['cdn.alpha.de', 2],
    ])
  })

  it('names countries', () => {
    expect(countryName('DE')).toBe('Germany')
    expect(countryName(null)).toBe('Unknown')
  })

  it('merges two issue lists without repeats, worst first', () => {
    const f = (id: number, severity: string) => ({ id, severity }) as Finding
    const merged = mergeIssues([f(1, 'info'), f(2, 'medium')], [f(2, 'medium'), f(3, 'critical')])
    expect(merged?.map((i) => i.id)).toEqual([3, 2, 1])
    expect(mergeIssues([f(1, 'info')], undefined)).toBeUndefined()
  })
})
