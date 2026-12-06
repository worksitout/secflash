// SettingsGroup: a named group of cards on a Settings tab, so a tab reads as a few sections and not
// one stack of equal blocks. Pair puts two small cards side by side; a bigger card (two-factor,
// sessions) stays outside a Pair at full width.
// Uses: React. Used by: AccountTab, AppearanceTab, GeneralTab.
import { type ReactNode, useId } from 'react'

export function SettingsGroup({ title, children }: { title: string; children: ReactNode }) {
  const id = useId()
  return (
    <section aria-labelledby={id}>
      <h2 id={id} className="mb-3 text-heading">
        {title}
      </h2>
      <div className="space-y-4">{children}</div>
    </section>
  )
}

/** Two small cards on one row; with one child it keeps half the width. */
export function Pair({ children }: { children: ReactNode }) {
  return <div className="grid grid-cols-2 items-start gap-4">{children}</div>
}
