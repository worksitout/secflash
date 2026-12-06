// The one search look. SearchInput filters a list: 36px high, the teal secondary accent (tinted
// fill, accent border, leading search icon), the calm field focus (sf-field), an X that clears it,
// Escape clears too. It types freely and reports the text after a short pause (DEBOUNCE_MS); a
// clear reports at once. A new `value` from outside (Clear filters, back/forward) shows in the box.
// SearchTrigger is the same field as a button that opens a search pop-up (the Ctrl+K command bar,
// the docs search), with the shortcut on the right.
// Uses: lucide-react, lib/utils. Used by: Issues, IssueSearch (app pages), Apps, Settings > Logs,
// CommandBar (CommandBarButton), DocsSidebar, docs-site.
import { Search, X } from 'lucide-react'
import * as React from 'react'
import { cn } from '@/lib/utils'

/** How long typing pauses before a search box reports its text. */
export const DEBOUNCE_MS = 200

const box =
  'flex h-9 w-full items-center rounded-md border border-accent-line bg-accent-surface text-sm text-fg'
const icon = 'size-4 shrink-0 text-accent'

export function SearchInput({
  value,
  onChange,
  label,
  placeholder,
  className,
  delay = DEBOUNCE_MS,
  autoFocus,
}: {
  value: string
  /** The text, after the pause; at once when cleared. */
  onChange: (q: string) => void
  /** The accessible name ("Search issues"). */
  label: string
  placeholder: string
  /** Sets the width (on the wrapper). */
  className?: string
  delay?: number
  autoFocus?: boolean
}) {
  const [text, setText] = React.useState(value)
  const sent = React.useRef(value)
  const input = React.useRef<HTMLInputElement>(null)
  // The latest onChange, so a parent re-render doesn't restart the pause.
  const report = React.useRef(onChange)
  React.useEffect(() => {
    report.current = onChange
  })

  // A change from outside (Clear filters, history) replaces what is in the box.
  React.useEffect(() => {
    // Trimmed: a page that trims what it stores must not eat the space just typed.
    if (value.trim() !== sent.current.trim()) {
      sent.current = value
      setText(value)
    }
  }, [value])

  React.useEffect(() => {
    if (text === sent.current) return
    const t = window.setTimeout(() => {
      sent.current = text
      report.current(text)
    }, delay)
    return () => window.clearTimeout(t)
  }, [text, delay])

  const clear = () => {
    setText('')
    sent.current = ''
    report.current('')
    input.current?.focus()
  }

  return (
    <div className={cn('relative', className)}>
      <Search
        className={cn(icon, 'pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2')}
        aria-hidden
      />
      <input
        ref={input}
        type="search"
        aria-label={label}
        placeholder={placeholder}
        value={text}
        autoFocus={autoFocus}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Escape' && text) {
            e.preventDefault()
            clear()
          }
        }}
        // The browser's own clear button is hidden; the X below is the same on every browser.
        className={cn(
          box,
          'sf-field pr-8 pl-8 placeholder:text-muted [&::-webkit-search-cancel-button]:appearance-none',
        )}
      />
      {text && (
        <button
          type="button"
          onClick={clear}
          aria-label="Clear search"
          title="Clear search"
          className="absolute top-1/2 right-1.5 flex size-6 -translate-y-1/2 cursor-pointer items-center justify-center rounded-sm text-muted hover:bg-hover hover:text-fg"
        >
          <X className="size-3.5" aria-hidden />
        </button>
      )}
    </div>
  )
}

/** The search field as a button that opens a search pop-up; `shortcut` shows on the right. */
export function SearchTrigger({
  text,
  shortcut,
  onClick,
  iconOnly,
  className,
  ...props
}: {
  text: string
  shortcut?: string
  onClick: () => void
  /** The collapsed sidebar rail: just the icon, centred. */
  iconOnly?: boolean
  className?: string
} & Omit<React.ComponentProps<'button'>, 'onClick' | 'children'>) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        box,
        'cursor-pointer gap-2 text-muted hover:border-accent hover:text-fg',
        iconOnly ? 'justify-center px-0' : 'px-2.5',
        className,
      )}
      {...props}
    >
      <Search className={icon} aria-hidden />
      {!iconOnly && (
        <>
          <span className="flex-1 text-left">{text}</span>
          {shortcut && (
            <kbd className="rounded border border-line px-1.5 font-mono text-[0.6875rem]">
              {shortcut}
            </kbd>
          )}
        </>
      )}
    </button>
  )
}
