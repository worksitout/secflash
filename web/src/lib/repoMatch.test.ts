// Unit tests for the repo suggestion: the GitHub website field first, then the app's name or its
// domain, case-insensitive, ignoring -web/-site/-app style endings and a ".com" in the repo name;
// no guess when nothing fits.
// Uses: vitest, lib/repoMatch. Used by: `pnpm test`.
import { domainLabel, repoStem, suggestRepo } from './repoMatch'

const app = { name: 'GreenLeaf', url: 'https://greenleaf.test' }

describe('repo suggestion', () => {
  it('reads the name part of a domain', () => {
    expect(domainLabel('greenleaf.test')).toBe('greenleaf')
    expect(domainLabel('www.greenleaf.test')).toBe('greenleaf')
    expect(domainLabel('app.shop.co.uk')).toBe('shop')
    expect(domainLabel('localhost')).toBe('localhost')
  })

  it('strips the owner, a domain ending and site-style suffixes from a repo name', () => {
    expect(repoStem('me/GreenLeaf')).toBe('greenleaf')
    expect(repoStem('me/greenleaf-web')).toBe('greenleaf')
    expect(repoStem('me/greenleaf_site')).toBe('greenleaf')
    expect(repoStem('me/greenleaf.com')).toBe('greenleaf')
    expect(repoStem('me/green-leaf-app')).toBe('greenleaf')
    // Only after a separator: whatsapp stays whatsapp.
    expect(repoStem('me/whatsapp')).toBe('whatsapp')
    // A repo that is only a suffix keeps its name.
    expect(repoStem('me/web')).toBe('web')
  })

  it('matches the domain label or the app name, case-insensitive', () => {
    expect(suggestRepo(app, [{ full_name: 'me/blog' }, { full_name: 'me/greenleaf' }])).toBe(
      'me/greenleaf',
    )
    expect(suggestRepo(app, [{ full_name: 'Org/GreenLeaf-Web' }])).toBe('Org/GreenLeaf-Web')
    const named = { name: 'Shop front', url: 'https://example.org' }
    expect(suggestRepo(named, [{ full_name: 'me/shop-front' }])).toBe('me/shop-front')
  })

  it('prefers the repo whose website field is the app address', () => {
    const repos = [
      { full_name: 'me/greenleaf', homepage: '' },
      { full_name: 'me/marketing', homepage: 'https://www.greenleaf.test/' },
    ]
    expect(suggestRepo(app, repos)).toBe('me/marketing')
  })

  it('takes the first match (the list is newest-pushed first)', () => {
    const repos = [{ full_name: 'me/greenleaf-site' }, { full_name: 'me/greenleaf' }]
    expect(suggestRepo(app, repos)).toBe('me/greenleaf-site')
  })

  it('never suggests an empty repo, even when its name or website matches', () => {
    const repos = [
      { full_name: 'me/greenleaf', empty: true },
      { full_name: 'me/site', homepage: 'https://greenleaf.test', empty: true },
    ]
    expect(suggestRepo(app, repos)).toBeNull()
    expect(suggestRepo(app, [...repos, { full_name: 'me/greenleaf-web' }])).toBe(
      'me/greenleaf-web',
    )
  })

  it('guesses nothing when no repo fits', () => {
    expect(suggestRepo(app, [{ full_name: 'me/blog' }, { full_name: 'me/green' }])).toBeNull()
    expect(suggestRepo(app, [])).toBeNull()
    expect(suggestRepo(app, undefined)).toBeNull()
    // Another site's homepage doesn't count.
    expect(
      suggestRepo(app, [{ full_name: 'me/blog', homepage: 'https://blog.example' }]),
    ).toBeNull()
  })
})
