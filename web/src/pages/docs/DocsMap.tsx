// DocsMap: the body of the docs front page, a map of the docs. A title, then every sidebar
// category in its own box, two to a row: its icon and name, what a reader comes there to do, and
// its pages as links. Built from DOC_GROUPS, so it lists what the sidebar lists.
// Uses: content (DOC_GROUPS), docs/GroupIcon, react-router.
// Used by: DocsHome (in the app), docs-site/PublicDocsApp (the public docs).
import { Link } from 'react-router'
import { DOC_GROUPS } from './content'
import { GroupIcon } from './GroupIcon'

export function DocsMap() {
  return (
    <div>
      <h1 className="mb-6 text-[2rem] leading-tight">Documentation</h1>
      <div className="grid grid-cols-2 gap-5">
        {DOC_GROUPS.map((group, i) => (
          <section
            key={group.label}
            aria-labelledby={`docs-cat-${i}`}
            className="surface rounded-lg border border-line px-7 py-6"
          >
            <div className="mb-2 flex items-center gap-2.5">
              <span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-accent-surface text-accent ring-1 ring-accent-line ring-inset">
                <GroupIcon name={group.icon} className="size-4" />
              </span>
              <h2 id={`docs-cat-${i}`} className="text-title leading-snug">
                {group.label}
              </h2>
            </div>
            <p className="mb-3 text-table leading-relaxed text-muted">{group.summary}</p>
            <ul className="space-y-1">
              {group.pages.map((page) => (
                <li key={page.id}>
                  <Link
                    to={`/docs/${page.id}`}
                    className="text-body text-prose no-underline hover:text-fg hover:underline hover:underline-offset-4"
                  >
                    {page.label}
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </div>
  )
}
