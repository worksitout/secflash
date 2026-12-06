// useLoadMore: "Load more" for a list whose rows are all in memory already. Gives the rows
// to show (the first page, then one more page per click) and the list's footer strip (Rows on
// the left, Load more, "Showing 25 of 156"), which shows nothing for a short list.
// Uses: ListFooter (LoadMoreFooter), lib/pageSize. Used by: AppAccordion (Home, Apps) and
// the Cloud page's lists (ProviderDetail, FindingKind, SetupParts, ContainerParts, FindApps).
import { type ReactNode, useState } from 'react'
import { LoadMoreFooter } from '@/components/ListFooter'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'

export function useLoadMore<T>(
  items: T[],
  /** The list isn't its card's last block: the strip keeps square corners. */
  square = false,
): { shown: T[]; footer: ReactNode } {
  const size = usePageSize(LIST_ROWS.cloud)
  const [pages, setPages] = useState(1)
  const shown = items.slice(0, size * pages)
  return {
    shown,
    footer: (
      <LoadMoreFooter
        rows={LIST_ROWS.cloud}
        square={square}
        shown={shown.length}
        total={items.length}
        more={shown.length < items.length}
        onMore={() => setPages((p) => p + 1)}
      />
    ),
  }
}
