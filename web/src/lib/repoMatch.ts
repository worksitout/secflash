// Guesses which of the GitHub token's repos belongs to an app, for "Looks like this one" in the
// repo pickers: first a repo whose GitHub website field is the app's address, then one whose name
// matches the app's name or its domain (greenleaf.test ↔ owner/greenleaf, owner/GreenLeaf-web).
// Only a suggestion: nothing is linked until the person presses Link or Save. Empty repos (nothing
// pushed yet) are never suggested.
// Uses: nothing. Used by: components/RepoLink, AppSettingsBlocks (RepoBlock), integrations/GithubAppRepos.

export interface RepoLike {
  full_name: string
  /** The repo's website field on GitHub ("" or missing when unset). */
  homepage?: string | null
  /** Nothing pushed yet: never suggested (there is nothing to scan). */
  empty?: boolean
}

export interface AppLike {
  name: string
  /** null for a repo-only app (no website): then only its name counts. */
  url: string | null
}

// Endings people add to a site's repo name: greenleaf-web, greenleaf_site, greenleaf.app.
// The separator is required, so whatsapp stays whatsapp.
const SUFFIX = /[-_.\s](web|website|site|app|frontend|front|www|landing|client|ui|webapp)$/
// Two-letter second labels of country domains (shop.co.uk, shop.com.au): the name is one further.
const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'ac', 'edu'])

function hostOf(url: string): string {
  try {
    return new URL(url.includes('://') ? url : `https://${url}`).hostname
      .toLowerCase()
      .replace(/^www\./, '')
  } catch {
    return ''
  }
}

/** Lowercase letters and digits only: "Green-Leaf" and "green_leaf" both become "greenleaf". */
const squash = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, '')

/** The name part of a domain: greenleaf.com → greenleaf, app.shop.co.uk → shop. */
export function domainLabel(host: string): string {
  const parts = host
    .toLowerCase()
    .replace(/^www\./, '')
    .split('.')
    .filter(Boolean)
  if (parts.length < 2) return parts[0] ?? ''
  let i = parts.length - 2
  if (i > 0 && SECOND_LEVEL.has(parts[i]) && parts[parts.length - 1].length === 2) i -= 1
  return parts[i]
}

/** A repo's name as an app would be called: no owner, no ".com"-style ending, no -web/-site. */
export function repoStem(fullName: string): string {
  let name = (fullName.split('/').pop() ?? '').toLowerCase()
  name = name.replace(/\.[a-z]{2,6}$/, '') // greenleaf.com → greenleaf
  const cut = name.replace(SUFFIX, '')
  if (cut) name = cut
  return squash(name)
}

/** The names an app could have as a repo: its domain's name part and its own name. */
function appStems(app: AppLike): string[] {
  const label = domainLabel(hostOf(app.url ?? ''))
  const fromName = app.name
    .trim()
    .toLowerCase()
    .replace(/\.[a-z]{2,6}$/, '')
  const stems = [label, label.replace(SUFFIX, ''), fromName, fromName.replace(SUFFIX, '')]
  return [...new Set(stems.map(squash).filter((s) => s.length >= 3))]
}

/** The repo that most likely holds this app's code, or null when none fits. */
export function suggestRepo(app: AppLike, all: readonly RepoLike[] | undefined): string | null {
  const repos = (all ?? []).filter((r) => !r.empty) // an empty repo has nothing to scan
  if (!repos.length) return null
  const host = hostOf(app.url ?? '')
  if (host) {
    const byHomepage = repos.find((r) => r.homepage && hostOf(r.homepage) === host)
    if (byHomepage) return byHomepage.full_name
  }
  const stems = appStems(app)
  if (!stems.length) return null
  // The list comes newest-pushed first, so the first match is the one being worked on.
  const byName = repos.find((r) => stems.includes(repoStem(r.full_name)))
  return byName?.full_name ?? null
}
