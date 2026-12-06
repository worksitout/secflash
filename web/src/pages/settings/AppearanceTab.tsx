// AppearanceTab: theme (dark, light or system) and text size (small, default, large).
// Both are saved in localStorage and applied on <html> (data-theme, data-text-size).
// Uses: src/lib/theme.ts, lucide-react, ui/card. Used by: SettingsPage.
import { Check, Monitor, Moon, Sun, type LucideIcon } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import {
  getChoice,
  getTextSize,
  setChoice,
  setTextSize,
  type TextSize,
  type ThemeChoice,
} from '@/lib/theme'
import { cn } from '@/lib/utils'

const THEMES: [ThemeChoice, string, LucideIcon][] = [
  ['dark', 'Dark', Moon],
  ['light', 'Light', Sun],
  ['system', 'System', Monitor],
]

// Each option shows its own name at its own size, so the choice previews itself.
const SIZES: [TextSize, string, string][] = [
  ['small', 'Small', 'text-[0.8125rem]'],
  ['default', 'Default', 'text-sm'],
  ['large', 'Large', 'text-base'],
]

function Option({
  picked,
  onPick,
  children,
}: {
  picked: boolean
  onPick: () => void
  children: ReactNode
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={picked}
      onClick={onPick}
      className={cn(
        'flex w-36 cursor-pointer items-center gap-2 rounded-md border bg-raised px-4 py-3 text-sm font-medium',
        picked ? 'border-fg' : 'border-line hover:border-muted',
      )}
    >
      {children}
      {picked && <Check className="ml-auto size-4 shrink-0" aria-hidden />}
    </button>
  )
}

export function AppearanceTab() {
  const [theme, setTheme] = useState<ThemeChoice>(getChoice())
  const [size, setSize] = useState<TextSize>(getTextSize())
  return (
    <div className="grid grid-cols-2 items-start gap-4">
      <Card>
        <CardHeader>
          <CardTitle>Theme</CardTitle>
        </CardHeader>
        <CardBody>
          <div role="radiogroup" aria-label="Theme" className="flex gap-3">
            {THEMES.map(([value, label, Icon]) => (
              <Option
                key={value}
                picked={theme === value}
                onPick={() => {
                  setChoice(value)
                  setTheme(value)
                }}
              >
                <Icon className="size-4" aria-hidden />
                {label}
              </Option>
            ))}
          </div>
          <p className="mt-3 text-xs text-muted">Saved in this browser.</p>
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Text size</CardTitle>
        </CardHeader>
        <CardBody>
          <div role="radiogroup" aria-label="Text size" className="flex gap-3">
            {SIZES.map(([value, label, look]) => (
              <Option
                key={value}
                picked={size === value}
                onPick={() => {
                  setTextSize(value)
                  setSize(value)
                }}
              >
                <span className={look}>{label}</span>
              </Option>
            ))}
          </div>
          <p className="mt-3 text-xs text-muted">
            Makes all text and spacing in SecFlash bigger or smaller. Saved in this browser.
          </p>
        </CardBody>
      </Card>
    </div>
  )
}
