// Tests for the Data paths groups and the folder blocks before drawing: splitting by what the paths
// reach or by kind of data (worst group first), which split opens first, numbering issues worst
// first, cutting the graph to one group, the first sentence of a fix, merging small folder blocks,
// and the canvas's zoom and fit.
// Uses: vitest, visuals (meta, folderBlocks, PanZoom, fixture). Used by: `pnpm test`.
import { FOLDERS, PATHS } from './fixture'
import { countsText, mergeSmall } from './folderBlocks'
import {
  defaultSplit,
  firstSentence,
  groupPaths,
  numberIssues,
  severityCounts,
  subset,
} from './meta'
import { fitView, zoomAround } from './PanZoom'

describe('groupPaths', () => {
  it('splits by what the paths reach, the worst group first', () => {
    const groups = groupPaths(PATHS, 'reach')
    expect(groups.map((g) => [g.key, g.label, g.edges.length])).toEqual([
      ['sql', 'Database query', 1],
      ['page', 'Page output', 2],
    ])
    expect(groups[0].color).toBe('var(--critical)')
    expect(groups[1].color).toBe('var(--medium)')
  })

  it('splits by kind of data, with Other input for the rest', () => {
    const groups = groupPaths(PATHS, 'kind')
    expect(groups.map((g) => [g.label, g.edges.map((e) => e.id)])).toEqual([
      ['Search text', ['1:1', '2:1']],
      ['Other input', ['3:1']],
    ])
  })

  it('opens By kind of data only when most paths have a kind', () => {
    expect(defaultSplit(PATHS)).toBe('kind')
    const unnamed = { ...PATHS, entries: PATHS.entries.map((e) => ({ ...e, kind: 'other' })) }
    expect(defaultSplit(unnamed)).toBe('reach')
  })
})

describe('numbers, subsets and fixes', () => {
  it('numbers each issue once, worst first', () => {
    const twice = [...PATHS.edges, { ...PATHS.edges[0], id: '1:2' }]
    expect([...numberIssues(twice)]).toEqual([
      [1, 1],
      [2, 2],
      [3, 3],
    ])
    expect(severityCounts(twice)).toEqual({ critical: 1, medium: 1, info: 1 })
  })

  it('keeps only the boxes a group’s paths touch', () => {
    const part = subset(PATHS, [PATHS.edges[0]])
    expect(part.entries.map((n) => n.id)).toEqual(['e:api/search.py:10'])
    expect(part.middles.map((n) => n.id)).toEqual(['m:db/query.py'])
    expect(part.sinks.map((n) => n.id)).toEqual(['s:sql'])
  })

  it('reads the first sentence of a fix', () => {
    expect(firstSentence('Pass q as a parameter. Then test it.')).toBe('Pass q as a parameter.')
    expect(firstSentence('Use os.path.basename(name)\nfirst.')).toBe(
      'Use os.path.basename(name) first.',
    )
    expect(firstSentence('No full stop')).toBe('No full stop')
  })
})

describe('folder blocks', () => {
  it('merges two or more small blocks into one', () => {
    const big = { ...FOLDERS.blocks[0], files: 2000 }
    const merged = mergeSmall([big, ...FOLDERS.blocks.slice(1)], 'files')
    expect(merged.map((b) => b.name)).toEqual(['api/', '3 smaller folders and files'])
    const last = merged[1]
    expect(last.kind).toBe('merged')
    expect(last.files).toBe(54)
    expect(last.issues).toBe(2)
    expect(last.finding_ids).toEqual([4, 5])
    // A single small block stays itself.
    expect(mergeSmall(FOLDERS.blocks, 'files').map((b) => b.name)).toEqual([
      'api/',
      'web/',
      'core/',
      '4 other files',
    ])
  })

  it('writes the counts', () => {
    expect(countsText(FOLDERS.blocks[0])).toBe('1 critical, 1 medium, 1 info')
    expect(countsText(FOLDERS.blocks[2])).toBe('No open issues')
  })
})

describe('canvas', () => {
  it('zooms around a point and fits the width with the top in view', () => {
    const v = zoomAround({ z: 1, x: 0, y: 0 }, 2, 100, 50)
    expect(v).toEqual({ z: 2, x: -100, y: -50 })
    expect(zoomAround({ z: 2.4, x: 0, y: 0 }, 2, 0, 0).z).toBe(2.5)
    const fitted = fitView({ w: 1048, h: 640 }, { w: 2000, h: 900 })
    expect(fitted.z).toBe(0.5)
    expect(fitted.y).toBe(12)
    const whole = fitView({ w: 1048, h: 640 }, { w: 2000, h: 1800 }, true)
    expect(whole.z).toBeCloseTo(592 / 1800)
    expect(fitView({ w: 0, h: 0 }, { w: 10, h: 10 })).toEqual({ z: 1, x: 0, y: 0 })
  })
})
