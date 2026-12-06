// Tests for the coverage data: every ID is a well formed, unique ATT&CK ID on a technique that is in
// the matrix, and Planned never reads as Watching. A Hit needs a live check, and the Live, Planned
// and Can't see counts add up without counting a technique twice.
// Uses: vitest, lib/attackCoverage, lib/attackMatrix. Used by: `pnpm test`.
import {
  COVERAGE,
  TRACKED,
  attackUrl,
  cellState,
  coverageCounts,
  distinctTechniques,
  tacticSummary,
  tacticUrl,
} from './attackCoverage'
import { ATTACK_TACTICS } from './attackMatrix'

const entries = Object.entries(COVERAGE)

describe('coverage data', () => {
  it('has the full matrix of 15 tactics', () => {
    expect(ATTACK_TACTICS).toHaveLength(15)
    for (const t of ATTACK_TACTICS) expect(t.id).toMatch(/^TA\d{4}$/)
  })

  it('gives every entry a well formed ATT&CK ID', () => {
    for (const [, e] of entries) expect(e.id).toMatch(/^T\d{4}(\.\d{3})?$/)
  })

  it('never uses one ID for two techniques', () => {
    const ids = entries.map(([, e]) => e.id)
    expect(new Set(ids).size).toBe(ids.length)
  })

  it('only names techniques that are in the matrix', () => {
    const names = distinctTechniques()
    for (const [name] of entries) expect(names).toContain(name)
  })

  it('says what, using what and how often for each entry', () => {
    for (const [, e] of entries) {
      expect(e.signal).not.toBe('')
      expect(e.source).not.toBe('')
      expect(e.every).not.toBe('')
    }
  })

  it('links a technique and a sub-technique to their MITRE pages', () => {
    expect(attackUrl('T1110')).toBe('https://attack.mitre.org/techniques/T1110/')
    expect(attackUrl('T1098.004')).toBe('https://attack.mitre.org/techniques/T1098/004/')
    expect(tacticUrl('TA0112')).toBe('https://attack.mitre.org/tactics/TA0112/')
  })
})

describe('honest states', () => {
  const planned = entries.find(([, e]) => !e.live)![0]
  const live = entries.find(([, e]) => e.live && e.level === 'watching')![0]

  it('shows a planned check as Planned, even at Watching level in the plan', () => {
    const watchingLater = entries.find(([, e]) => !e.live && e.level === 'watching')![0]
    expect(cellState(watchingLater)).toBe('planned')
    expect(cellState(planned)).toBe('planned')
  })

  it("shows a technique with no entry as Can't see", () => {
    expect(cellState('Audio Capture')).toBe('cant-see')
  })

  it('shows a Hit only on a live check', () => {
    expect(cellState(live, new Set([live]))).toBe('hit')
    expect(cellState(planned, new Set([planned]))).toBe('planned')
  })

  it('counts Live and Planned separately, each technique once', () => {
    const c = coverageCounts()
    const liveNames = entries.filter(([, e]) => e.live)
    expect(c.live).toBe(liveNames.length)
    expect(c.live).toBe(c.watching + c.partly)
    expect(c.planned).toBe(entries.length - liveNames.length)
    expect(c.live + c.planned + c.cantSee).toBe(distinctTechniques().length)
    expect(c.hit).toBe(0)
  })

  it('counts only live hits', () => {
    expect(coverageCounts(new Set([live, planned])).hit).toBe(1)
  })

  it('adds up per tactic, and the seen figure leaves Planned out', () => {
    for (const t of ATTACK_TACTICS) {
      const s = tacticSummary(t)
      expect(s.watching + s.partly + s.planned + s.cantSee).toBe(t.techniques.length)
      expect(s.seen).toBe(s.watching + s.partly)
    }
  })

  it('marks every tracked row Live or Planned, with both present', () => {
    expect(TRACKED.some((t) => t.live)).toBe(true)
    expect(TRACKED.some((t) => !t.live)).toBe(true)
  })
})
