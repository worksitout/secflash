// DocsNav: the docs' page list. Every page under its section: a teal icon and label, a hairline
// between sections, pages on a guide line; the open page has the shared "on" look and brand dot.
// Uses: ui/active-mark, docs/GroupIcon, content (DOC_GROUPS), react-router.
// Used by: DocsSidebar (in the app), docs-site/PublicDocsApp (the public docs).
import { NavLink } from 'react-router'
import { ActiveMark } from '@/components/ui/active-mark'
import { GroupIcon } from '@/pages/docs/GroupIcon'
import { DOC_GROUPS } from '@/pages/docs/content'
import { cn } from '@/lib/utils'

export function DocsNav({ className }: { className?: string }) {
  return (
    <nav aria-label="Documentation" className={className}>
      {DOC_GROUPS.map((group, i) => (
        <div key={group.label} className={cn(i > 0 && 'mt-3 border-t border-line pt-3')}>
          <div className="mb-1 flex items-center gap-2.5 px-2 py-1">
            <span className="flex size-6 shrink-0 items-center justify-center rounded-md bg-accent-surface text-accent ring-1 ring-accent-line ring-inset">
              <GroupIcon name={group.icon} className="size-3.5" />
            </span>
            <span className="font-heading text-[0.8125rem] font-extrabold text-fg">
              {group.label}
            </span>
          </div>
          <div className="ml-5 space-y-0.5 border-l border-line pl-2">
            {group.pages.map((page) => (
              <NavLink
                key={page.id}
                to={`/docs/${page.id}`}
                className={({ isActive }) =>
                  cn(
                    'flex items-center gap-2 rounded-md px-2.5 py-[0.4375rem] text-sm leading-snug no-underline transition-colors',
                    isActive
                      ? 'state-on'
                      : 'text-prose hover:bg-active-hover hover:text-fg active:bg-active-press',
                  )
                }
              >
                {({ isActive }) => (
                  <>
                    <span className="min-w-0 flex-1">{page.label}</span>
                    {isActive && <ActiveMark />}
                  </>
                )}
              </NavLink>
            ))}
          </div>
        </div>
      ))}
    </nav>
  )
}
