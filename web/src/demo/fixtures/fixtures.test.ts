// Tests for the demo's made-up data: every route answers, also for an id the demo doesn't know;
// filters and paging work; ids line up across fixtures; only .example hosts and documentation
// addresses appear; only advisories CISA really lists are marked exploited; and cloud and server
// findings carry a real code of the right group, and detections a real code and technique; each
// newest report has a table by NIST SP 800-53 control with real controls.
// Uses: vitest, demo/answer, demo/routes, demo/fixtures, lib/issueCodes. Used by: `pnpm test`.
import { codeInfo, nistInfo } from '@/lib/issueCodes'
import { makeAnswer } from '../answer'
import { ROUTES } from '../routes'
import { alertList } from './alerts'
import type { detections } from './detections'
import { allFindings, issuePage, seedById } from './findings'
import { monitorFeed } from './monitoring'
import { controlsById } from './report-controls'
import { reportById } from './reports'
import { SCAN_PLANS } from './scan-plan'
import { scanList } from './scans'
import { threatList, threatSummary } from './threats'

const answer = makeAnswer(ROUTES)
const read = async (path: string) => {
  const res = answer('GET', new URL(path, 'http://demo.test'))
  expect(res.status, path).toBe(200)
  return res.json()
}
const fill = (path: string, value: string) => path.replace(/\{\w+\}/g, value)
const paths = Object.keys(ROUTES)
const NOT_REPORTS = paths.filter((p) => !p.startsWith('/api/reports'))

describe('demo data', () => {
  it.each(paths)('%s answers, for a known id and an unknown one', async (path) => {
    expect(await read(fill(path, '1'))).toBeTruthy()
    expect(await read(fill(path, '424242'))).toBeTruthy()
  })

  it('gives every cloud and server finding its code', async () => {
    const cloud = (await read('/api/cloud')) as { findings: { code: string }[] }[]
    const audit = (await read('/api/servers/1/audits/latest')) as {
      findings: { code: string }[]
      expected: { code: string }[]
    }
    const hosting = cloud.flatMap((c) => c.findings.map((f) => f.code))
    const server = [...audit.findings, ...audit.expected].map((f) => f.code)
    expect(hosting.length).toBeGreaterThan(0)
    expect(server.length).toBeGreaterThan(0)
    for (const code of hosting) expect(codeInfo(code)?.group, code).toBe('cloud')
    for (const code of server) expect(codeInfo(code)?.group, code).toBe('server')
  })

  it('builds every report, and each one is its own scan', () => {
    for (const plan of SCAN_PLANS) {
      const r = reportById(plan.id)
      expect(r.scan.id).toBe(plan.id)
      expect(r.app.id).toBe(plan.app)
      expect(r.summary?.summary).toBeTruthy()
    }
  })

  it('gives each newest report a table by control, with real controls and counts', () => {
    for (const app of [1, 2, 3]) {
      const newest = [...SCAN_PLANS].reverse().find((p) => p.app === app && p.key === 'r0')
      const v = controlsById(newest?.id ?? 0)
      expect(v.controls.length, `app ${app}`).toBeGreaterThan(3)
      for (const c of v.controls) {
        expect(nistInfo(c.id)?.name).toBe(c.name)
        expect(c.checks.length).toBeGreaterThan(0)
        expect(c.findings.length).toBe(c.open + c.fixed)
      }
    }
    const shop = controlsById(reportById(0).scan.id)
    expect(shop.controls.some((c) => c.open > 0)).toBe(true)
  })

  it('makes each app’s newest report rich in every group', () => {
    for (const app of [1, 2, 3]) {
      const newest = [...SCAN_PLANS].reverse().find((p) => p.app === app && p.key === 'r0')
      const r = reportById(newest?.id ?? 0)
      expect(r.groups.map((g) => g.key)).toEqual(['security', 'exposure', 'speed', 'email'])
      for (const g of r.groups) expect(g.counts.medium + g.counts.info).toBeGreaterThan(0)
      const privacy = r.groups[0].subgroups?.find((s) => s.number === 500)
      expect(privacy?.ran).toBe(true)
    }
  })

  it('has fixed, expected, ignored and come-back issues, and reads them through the status filter', () => {
    const count = (status: string) =>
      issuePage(new URLSearchParams({ status })).total
    expect(count('open')).toBeGreaterThan(20)
    expect(count('fixed')).toBeGreaterThan(5)
    expect(count('expected')).toBeGreaterThan(0)
    expect(count('ignored')).toBeGreaterThan(0)
    expect(allFindings().some((f) => seedById(f.id)?.back)).toBe(true)
  })

  it('filters and pages the issue list', () => {
    const open = issuePage(new URLSearchParams())
    const one = issuePage(new URLSearchParams({ app_id: '2', severity: 'medium' }))
    expect(one.items.every((f) => f.app_id === 2 && f.severity === 'medium')).toBe(true)
    expect(one.by_severity?.info).toBeGreaterThan(0)
    const page = issuePage(new URLSearchParams({ limit: '10', offset: '10' }))
    expect(page.items).toHaveLength(10)
    expect(page.total).toBe(open.total)
    expect(page.items[0].id).toBe(open.items[10].id)
    expect(issuePage(new URLSearchParams({ q: 'jquery' })).total).toBe(1)
    expect(issuePage(new URLSearchParams({ project_id: '2' })).items.every((f) => f.app_id === 2)).toBe(
      true,
    )
  })

  it('filters reports', () => {
    expect(scanList(new URLSearchParams({ app_id: '3', limit: '100' })).every((s) => s.app_id === 3)).toBe(
      true,
    )
    const pushes = scanList(new URLSearchParams({ trigger: 'commit' }))
    expect(pushes.length).toBeGreaterThan(0)
    expect(pushes.every((s) => s.trigger === 'commit')).toBe(true)
    expect(scanList(new URLSearchParams({ limit: '2' }))).toHaveLength(2)
  })

  it('points every link at something that exists', () => {
    const scans = new Set(SCAN_PLANS.map((p) => p.id))
    for (const f of allFindings()) expect(scans.has(f.scan_id ?? 0), f.title).toBe(true)
    for (const row of monitorFeed())
      if (row.finding_id !== null) expect(seedById(row.finding_id), row.title).toBeTruthy()
    for (const a of alertList(new URLSearchParams({ limit: '100' })))
      if (a.finding_id) expect(seedById(a.finding_id), a.title).toBeTruthy()
  })

  it('has changes the hourly look saw on an app, each with a value before and now', () => {
    const drift = monitorFeed().filter((r) => r.source === 'drift')
    expect(drift.length).toBeGreaterThan(2)
    expect(drift.every((r) => r.finding_id === null && r.old_value && r.new_value)).toBe(true)
    expect(drift.some((r) => r.severity === 'medium')).toBe(true)
  })

  it('has detections with a real code and technique, one of them marked as expected', async () => {
    const { state, items } = (await read('/api/detections')) as ReturnType<typeof detections>
    expect(state.running).toBe(true)
    expect(items.length).toBeGreaterThan(2)
    expect(items.some((d) => d.status === 'expected')).toBe(true)
    for (const d of items) {
      expect(codeInfo(d.code)?.group, d.code).toBe('detections')
      expect(d.techniques.length, d.code).toBeGreaterThan(0)
    }
    expect(state.new_last_7_days).toBe(items.filter((d) => d.status === 'new').length)
  })

  it('shows a push’s repo row with its commit', () => {
    const pushed = monitorFeed().filter((r) => r.push)
    expect(pushed.length).toBeGreaterThan(0)
    expect(pushed.every((r) => r.commit.length === 7 && r.repo)).toBe(true)
  })

  it('uses only .example hosts and documentation addresses', async () => {
    // The repo scan's suggestions link to each real project's own page, on purpose, and so does
    // the Protections list (each tool's own site and sign-up page).
    const madeUp = NOT_REPORTS.filter((p) => p !== '/api/cloud/repos' && p !== '/api/protections')
    const bodies = await Promise.all(madeUp.map((p) => read(fill(p, '1'))))
    const text = JSON.stringify(bodies)
    const hosts = [...text.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)].map((m) => m[1].toLowerCase())
    const strange = hosts.filter(
      (h) =>
        !h.endsWith('.example') &&
        // The agent prompts' examples use .example.test, reserved for examples like .example.
        !h.endsWith('.example.test') &&
        h !== 'osv.dev' &&
        // A base image's advisories on the Cloud page are real ones, linked to their own pages.
        h !== 'nvd.nist.gov' &&
        // A detection's technique links to MITRE's own page.
        h !== 'attack.mitre.org' &&
        // The data map names two real tags by their own script addresses, so their logos show.
        h !== 'www.googletagmanager.com' &&
        h !== 'connect.facebook.net' &&
        // Commands copied from core/protections.py: each project's own install address.
        h !== 'install.crowdsec.net' &&
        h !== 'tailscale.com' &&
        h !== 'github.com' &&
        h !== 'raw.githubusercontent.com' &&
        h !== '127.0.0.1',
    )
    expect([...new Set(strange)]).toEqual([])
    const ips = [...text.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g)].map((m) => m[0])
    const real = ips.filter((ip) => !/^(203\.0\.113\.|127\.0\.0\.|0\.0\.0\.0)/.test(ip))
    expect([...new Set(real)]).toEqual([])
  })

  it('marks exploited only what CISA lists', () => {
    const all = threatList(new URLSearchParams()).items
    expect(all.filter((t) => t.exploited).flatMap((t) => t.cves).sort()).toEqual([
      'CVE-2021-44228',
      'CVE-2023-44487',
      'CVE-2024-4577',
    ])
    expect(threatSummary(new URLSearchParams()).exploited).toBe(1)
  })

  it('gives a threat state its own tab', () => {
    const list = threatList(new URLSearchParams({ state: 'fixed' }))
    expect(list.items.length).toBeGreaterThan(0)
    expect(list.items.every((t) => t.state === 'fixed' && t.fixed_at)).toBe(true)
  })
})
