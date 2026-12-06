// IssueSearch: the search box of an app page's issue lists (Security and its sections, Exposure,
// Email and domain), the same look as the Issues search. Filters by title or location on
// the page; while searching it says how many match, in a polite live region for screen readers,
// and a red "Clear search" ends the row. matchesSearch() is the rule the pages filter with.
// Uses: ui/search (SearchInput), ClearFilters. Used by: SecurityPage, ExposurePage,
// EmailPage.
import { ClearFilters } from '@/components/ClearFilters'
import { SearchInput } from '@/components/ui/search'

/** True when the title or location holds every word of the search, any case. */
export function matchesSearch(
  item: { title: string; location?: string | null },
  q: string,
): boolean {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean)
  if (words.length === 0) return true
  const text = `${item.title} ${item.location ?? ''}`.toLowerCase()
  return words.every((w) => text.includes(w))
}

export function IssueSearch({
  value,
  onChange,
  shown,
  total,
  noun = 'issue',
}: {
  value: string
  onChange: (q: string) => void
  /** How many match now, and how many there are; undefined while loading. */
  shown?: number
  total?: number
  noun?: string
}) {
  const searching = value.trim() !== '' && shown !== undefined && total !== undefined
  return (
    <div className="flex items-center gap-3">
      <SearchInput
        label={`Search ${noun}s`}
        placeholder="Search title or location"
        value={value}
        onChange={onChange}
        className="w-60"
      />
      <span aria-live="polite" className="text-xs text-muted">
        {searching ? `${shown} of ${total} ${noun}${total === 1 ? '' : 's'} match` : ''}
      </span>
      {value.trim() !== '' && <ClearFilters label="Clear search" onClick={() => onChange('')} />}
    </div>
  )
}
