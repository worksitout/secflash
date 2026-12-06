// Select: the app's one dropdown, in place of the browser's own. The closed field matches Input;
// the open list is a card that caps its height (a cut row shows there is more) and scrolls.
// Options come from `options` (each may carry a logo or icon) or plain <option> children; `search`
// adds a filter box, `allowCustom` lets a typed value be picked. Fully usable from the keyboard.
// Uses: radix-ui Popover, lucide-react, lib/utils. Used by: every form and filter row, ListFooter.
import { Check, ChevronDown, Search } from 'lucide-react'
import { Popover } from 'radix-ui'
import * as React from 'react'
import { cn } from '@/lib/utils'

export interface SelectOption {
  value: string | number
  label: React.ReactNode
  /** The plain words of the label, for search and type-ahead; read from `label` when it is text. */
  text?: string
  /** A leading logo or icon (components/Logo, or a Lucide icon). */
  icon?: React.ReactNode
  disabled?: boolean
}

interface Item {
  value: string
  label: React.ReactNode
  text: string
  icon?: React.ReactNode
  disabled: boolean
}

function textOf(node: React.ReactNode): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(textOf).join('')
  if (React.isValidElement<{ children?: React.ReactNode }>(node)) return textOf(node.props.children)
  return ''
}

/** The <option> children as items (fragments and conditionals are looked through). */
function fromChildren(children: React.ReactNode): Item[] {
  const out: Item[] = []
  React.Children.forEach(children, (child) => {
    if (!React.isValidElement<React.ComponentProps<'option'>>(child)) return
    if (child.type === React.Fragment) out.push(...fromChildren(child.props.children))
    else if (child.type === 'option')
      out.push({
        value: String(child.props.value ?? ''),
        label: child.props.children,
        text: textOf(child.props.children),
        disabled: Boolean(child.props.disabled),
      })
  })
  return out
}

const SIZES = {
  md: 'h-9 gap-2 px-3',
  sm: 'h-8 gap-1.5 px-2.5',
} as const
// The text size stays out of cn(): tailwind-merge reads a named size (text-meta) as a colour and
// would drop the text colour beside it.
const TEXT = { md: 'text-body', sm: 'text-meta' } as const

export interface SelectProps {
  id?: string
  value: string | number | null | undefined
  onValueChange: (value: string) => void
  options?: SelectOption[]
  /** Plain <option> elements, as in a native select. */
  children?: React.ReactNode
  /** Shown while nothing is picked. */
  placeholder?: string
  disabled?: boolean
  /** A filter box above the list. */
  search?: boolean
  searchPlaceholder?: string
  /** With `search`: what was typed can be picked when it isn't in the list. */
  allowCustom?: boolean
  size?: keyof typeof SIZES
  /** On the closed field (its width). */
  className?: string
  title?: string
  'aria-label'?: string
  'aria-describedby'?: string
}

export function Select({
  id,
  value,
  onValueChange,
  options,
  children,
  placeholder,
  disabled = false,
  search = false,
  searchPlaceholder = 'Search',
  allowCustom = false,
  size = 'md',
  className,
  title,
  ...aria
}: SelectProps) {
  const listId = React.useId()
  const [open, setOpen] = React.useState(false)
  const [query, setQuery] = React.useState('')
  const [active, setActive] = React.useState(0)
  const trigger = React.useRef<HTMLButtonElement>(null)
  const input = React.useRef<HTMLInputElement>(null)
  const list = React.useRef<HTMLDivElement>(null)
  const typed = React.useRef({ text: '', at: 0 })
  const outside = React.useRef(false)

  const all = React.useMemo<Item[]>(
    () =>
      options
        ? options.map((o) => ({
            value: String(o.value),
            label: o.label,
            text: o.text ?? textOf(o.label),
            icon: o.icon,
            disabled: Boolean(o.disabled),
          }))
        : fromChildren(children),
    [options, children],
  )
  const current = String(value ?? '')
  const picked = all.find((o) => o.value === current)

  const items = React.useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return all
    const hits = all.filter((o) => o.text.toLowerCase().includes(q))
    if (allowCustom && !all.some((o) => o.value.toLowerCase() === q))
      hits.push({
        value: query.trim(),
        label: `Use “${query.trim()}”`,
        text: query.trim(),
        disabled: false,
      })
    return hits
  }, [all, query, allowCustom])

  function show() {
    if (disabled) return
    const at = all.findIndex((o) => o.value === current && !o.disabled)
    outside.current = false
    setQuery('')
    setActive(
      at >= 0
        ? at
        : Math.max(
            0,
            all.findIndex((o) => !o.disabled),
          ),
    )
    setOpen(true)
  }

  function pick(item: Item | undefined) {
    if (!item || item.disabled) return
    setOpen(false)
    if (item.value !== current) onValueChange(item.value)
  }

  /** The next enabled row from `from`, stepping by `step`; stays put when there is none. */
  function step(from: number, by: 1 | -1): number {
    for (let i = from + by; i >= 0 && i < items.length; i += by) if (!items[i].disabled) return i
    return from
  }

  // Keep the lit row in view (the picked one when the list opens).
  React.useEffect(() => {
    if (!open) return
    const row = list.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)
    row?.scrollIntoView?.({ block: 'nearest' })
  }, [open, active, items])

  function onKeyDown(e: React.KeyboardEvent) {
    if (e.key === 'ArrowDown') setActive((a) => step(a, 1))
    else if (e.key === 'ArrowUp') setActive((a) => step(a, -1))
    else if (e.key === 'Home' && !search) setActive(step(-1, 1))
    else if (e.key === 'End' && !search) setActive(step(items.length, -1))
    else if (e.key === 'Enter' || (e.key === ' ' && !search)) pick(items[active])
    else if (e.key === 'Tab') setOpen(false)
    else {
      // No search box: typing the first letters jumps to the row that starts with them.
      if (!search && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const now = Date.now()
        const text = (now - typed.current.at > 600 ? '' : typed.current.text) + e.key.toLowerCase()
        typed.current = { text, at: now }
        const at = items.findIndex((o) => !o.disabled && o.text.toLowerCase().startsWith(text))
        if (at >= 0) setActive(at)
      }
      return
    }
    e.preventDefault()
  }

  // A value the list doesn't hold: a typed one shows as typed; otherwise the placeholder, or, as
  // a native select does, the first option (the "All apps" of a filter whose list is loading).
  const shown =
    picked ??
    (current && allowCustom
      ? { label: current, icon: undefined }
      : placeholder
        ? null
        : (all[0] ?? null))

  return (
    <Popover.Root open={open} onOpenChange={(o) => (o ? show() : setOpen(false))}>
      <Popover.Anchor asChild>
        <button
          ref={trigger}
          id={id}
          type="button"
          role="combobox"
          aria-haspopup="listbox"
          aria-expanded={open}
          aria-controls={open ? listId : undefined}
          disabled={disabled}
          title={title}
          data-value={current}
          {...aria}
          onClick={() => (open ? setOpen(false) : show())}
          onKeyDown={(e) => {
            if (!open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
              e.preventDefault()
              show()
            }
          }}
          className={cn(
            'sf-field flex w-full cursor-pointer items-center rounded-md border border-field-line bg-field text-left text-fg enabled:hover:border-muted disabled:cursor-not-allowed disabled:opacity-50',
            SIZES[size],
            className,
          )}
        >
          {shown?.icon && <span className="flex shrink-0 items-center">{shown.icon}</span>}
          <span className={`min-w-0 flex-1 truncate ${TEXT[size]} ${shown ? '' : 'text-muted'}`}>
            {shown ? shown.label : placeholder}
          </span>
          <ChevronDown
            className={cn('shrink-0 text-muted', size === 'sm' ? 'size-3.5' : 'size-4')}
            aria-hidden
          />
        </button>
      </Popover.Anchor>
      <Popover.Portal>
        <Popover.Content
          align="start"
          sideOffset={4}
          collisionPadding={8}
          onOpenAutoFocus={(e) => {
            e.preventDefault()
            ;(search ? input.current : list.current)?.focus()
          }}
          onCloseAutoFocus={(e) => {
            e.preventDefault()
            // Back to the field, unless a click elsewhere already moved the focus.
            if (!outside.current) trigger.current?.focus()
          }}
          // A click on the field itself is the field's to handle (it closes the list).
          onInteractOutside={(e) => {
            if (trigger.current?.contains(e.target as Node)) e.preventDefault()
            else outside.current = true
          }}
          onKeyDown={onKeyDown}
          // Inside a pop-up the page's scroll lock would swallow the wheel; keep it for the list.
          onWheel={(e) => e.stopPropagation()}
          onTouchMove={(e) => e.stopPropagation()}
          className="z-50 flex max-w-[min(30rem,var(--radix-popover-content-available-width))] min-w-[max(8rem,var(--radix-popover-trigger-width))] flex-col rounded-lg border border-pop-line bg-pop [background-image:var(--surface-sheen)] shadow-[var(--surface-edge),var(--pop-shadow)]"
        >
          {search && (
            <div className="flex h-9 shrink-0 items-center gap-2 border-b border-pop-line px-3">
              <Search className="size-4 shrink-0 text-muted" aria-hidden />
              <input
                ref={input}
                role="searchbox"
                aria-label={searchPlaceholder}
                aria-controls={listId}
                aria-activedescendant={items[active] ? `${listId}-${active}` : undefined}
                autoComplete="off"
                spellCheck={false}
                placeholder={searchPlaceholder}
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value)
                  setActive(0)
                }}
                className="h-full min-w-0 flex-1 bg-transparent text-body text-fg outline-none placeholder:text-muted"
              />
            </div>
          )}
          <div
            ref={list}
            id={listId}
            role="listbox"
            tabIndex={-1}
            aria-label={aria['aria-label'] ?? placeholder ?? 'Options'}
            aria-activedescendant={!search && items[active] ? `${listId}-${active}` : undefined}
            className="max-h-[min(21.75rem,var(--radix-popover-content-available-height))] overflow-y-auto p-1 outline-none"
          >
            {items.length === 0 && (
              <p className={`px-2 py-1.5 text-muted ${TEXT[size]}`}>No matches</p>
            )}
            {items.map((o, i) => {
              const on = o.value === current
              return (
                <div
                  key={`${o.value}:${i}`}
                  id={`${listId}-${i}`}
                  role="option"
                  aria-selected={on}
                  aria-disabled={o.disabled || undefined}
                  data-index={i}
                  data-value={o.value}
                  onPointerMove={() => !o.disabled && i !== active && setActive(i)}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => pick(o)}
                  className={cn(
                    'flex items-center gap-2 rounded-md px-2 py-1.5',
                    TEXT[size],
                    o.disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer',
                    i === active && !o.disabled && 'bg-pop-hover',
                    on && 'font-medium',
                  )}
                >
                  {o.icon && <span className="flex shrink-0 items-center">{o.icon}</span>}
                  <span className="min-w-0 flex-1 truncate">{o.label}</span>
                  <Check
                    className={cn('size-4 shrink-0 text-muted', !on && 'invisible')}
                    aria-hidden
                  />
                </div>
              )
            })}
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}
