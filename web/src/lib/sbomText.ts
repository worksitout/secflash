// One line of counts for an SBOM: packages, different licences, and how many packages have no
// licence anyone could read (their lockfile names none and no registry answered).
// Uses: nothing. Used by: pages/app/CodeSection, components/report/Subgroup.

export interface SbomCounts {
  packages: number
  licenses: number
  /** Packages with no known licence, per ecosystem ("PyPI": 40). */
  no_licence?: Record<string, number>
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

export function sbomText(sbom: SbomCounts): string {
  const notKnown = Object.values(sbom.no_licence ?? {}).reduce((sum, n) => sum + n, 0)
  const known = `${plural(sbom.packages, 'package')}, ${plural(sbom.licenses, 'licence')}`
  return notKnown > 0 ? `${known}, licence not known for ${notKnown}` : known
}
