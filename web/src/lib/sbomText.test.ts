// Tests for the SBOM count line: plurals, and the "licence not known" count only when there is one.
// Uses: vitest, ./sbomText. Used by: pnpm test.
import { describe, expect, it } from 'vitest'
import { sbomText } from './sbomText'

describe('sbomText', () => {
  it('counts packages and licences', () => {
    expect(sbomText({ packages: 642, licenses: 12 })).toBe('642 packages, 12 licences')
    expect(sbomText({ packages: 1, licenses: 1, no_licence: {} })).toBe('1 package, 1 licence')
  })

  it('says how many packages have no known licence', () => {
    const sbom = { packages: 642, licenses: 12, no_licence: { PyPI: 40, Go: 12 } }
    expect(sbomText(sbom)).toBe('642 packages, 12 licences, licence not known for 52')
  })
})
