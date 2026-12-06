// Tests for Monitoring's scope rules: what a URL names, how the scope is written back without
// losing the other filters, which of URL, switcher and remembered app wins, and what happens to a
// project or app that no longer exists.
// Uses: vitest, lib/monitorScope. Used by: `pnpm test`.
import {
  NO_SCOPE,
  readScopeParams,
  readStoredApp,
  resolveScope,
  storeApp,
  writeScopeParams,
} from './monitorScope'

const LISTS = {
  projects: [
    { id: 4, name: 'Mine' },
    { id: 9, name: 'Other' },
  ],
  apps: [
    { id: 1, name: 'shop', project_id: 9 },
    { id: 3, name: 'intranet', project_id: 4 },
  ],
}

const params = (text: string) => new URLSearchParams(text)

afterEach(() => localStorage.clear())

describe('the scope in the URL', () => {
  it('reads a project, an app, or both', () => {
    expect(readScopeParams(params('project=9'))).toEqual({ projectId: 9, appId: null })
    expect(readScopeParams(params('project=9&app=1'))).toEqual({ projectId: 9, appId: 1 })
    expect(readScopeParams(params('app=1'))).toEqual({ projectId: null, appId: 1 })
  })

  it('names nothing without one, or with something that is not an id', () => {
    expect(readScopeParams(params('severity=critical'))).toBeNull()
    expect(readScopeParams(params('project=Store&app=shop'))).toBeNull()
    expect(readScopeParams(params('project=0&app=-2'))).toBeNull()
  })

  it('is written beside the other filters, and All projects leaves no trace', () => {
    const before = params('tab=fixed&severity=critical')
    expect(writeScopeParams(before, { projectId: 9, appId: 1 }).toString()).toBe(
      'tab=fixed&severity=critical&project=9&app=1',
    )
    expect(writeScopeParams(params('project=9&app=1&q=ssh'), NO_SCOPE).toString()).toBe('q=ssh')
  })

  it('drops a repo or server picked inside the old scope, only when the scope changes', () => {
    const before = params('project=9&repo=acme%2Fshop')
    expect(writeScopeParams(before, { projectId: 4, appId: null }).get('repo')).toBeNull()
    expect(writeScopeParams(before, { projectId: 9, appId: null }).get('repo')).toBe('acme/shop')
  })
})

describe('which scope is in force', () => {
  it('takes the URL over the switcher', () => {
    expect(resolveScope({ projectId: 9, appId: null }, 4, null, LISTS)).toEqual({
      projectId: 9,
      appId: null,
    })
  })

  it('starts from the switcher when the URL names nothing', () => {
    expect(resolveScope(null, 4, null, LISTS)).toEqual({ projectId: 4, appId: null })
    expect(resolveScope(null, null, null, LISTS)).toEqual(NO_SCOPE)
  })

  it('brings back the remembered app only inside the switcher’s project', () => {
    const stored = { projectId: 9, appId: 1 }
    expect(resolveScope(null, 9, stored, LISTS)).toEqual({ projectId: 9, appId: 1 })
    expect(resolveScope(null, 4, stored, LISTS)).toEqual({ projectId: 4, appId: null })
    expect(resolveScope(null, null, stored, LISTS)).toEqual(NO_SCOPE)
  })

  it('gives an app its own project, whatever the URL said', () => {
    expect(resolveScope({ projectId: 4, appId: 1 }, null, null, LISTS)).toEqual({
      projectId: 9,
      appId: 1,
    })
  })

  it('falls back a level for an app or project that is gone', () => {
    expect(resolveScope({ projectId: 9, appId: 77 }, null, null, LISTS)).toEqual({
      projectId: 9,
      appId: null,
    })
    expect(resolveScope({ projectId: 77, appId: null }, null, null, LISTS)).toEqual(NO_SCOPE)
  })

  it('trusts the ids until the lists have loaded', () => {
    expect(resolveScope({ projectId: 77, appId: 88 }, 4, null)).toEqual({
      projectId: 77,
      appId: 88,
    })
  })
})

describe('the remembered app', () => {
  it('is kept with its project, and cleared by a scope without an app', () => {
    storeApp({ projectId: 9, appId: 1 })
    expect(readStoredApp()).toEqual({ projectId: 9, appId: 1 })
    storeApp({ projectId: 9, appId: null })
    expect(readStoredApp()).toBeNull()
  })

  it('reads as nothing when the stored text is not a pair of ids', () => {
    localStorage.setItem('secflash.monitorApp', 'shop')
    expect(readStoredApp()).toBeNull()
  })

  it('does not fail when the browser refuses storage', () => {
    const get = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    const set = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked')
    })
    expect(readStoredApp()).toBeNull()
    expect(() => storeApp({ projectId: 9, appId: 1 })).not.toThrow()
    get.mockRestore()
    set.mockRestore()
  })
})
