// shadcn/ui Sonner: toast host styled with the tokens. A success toast is the good state of the
// colour map: ok-green icon and a faint ok tint and line (tokens.css); the rest stay neutral.
// Uses: sonner. Used by: src/App.tsx.
import { Toaster as Sonner } from 'sonner'

export function Toaster() {
  return (
    <Sonner
      position="bottom-right"
      // A modal dialog turns off pointer events on the page; a toast's Undo must still work.
      className="pointer-events-auto"
      toastOptions={{
        classNames: {
          // A flat ok tint laid over the card fill (the same trick as .sf-field), so it stays opaque.
          success:
            'border-ok-line! bg-[linear-gradient(var(--ok-surface),var(--ok-surface))]! [&_[data-icon]]:text-ok',
        },
        style: {
          background: 'var(--card)',
          color: 'var(--text)',
          border: '1px solid var(--line)',
          borderRadius: 'var(--radius)',
          fontFamily: 'var(--font-body)',
        },
      }}
    />
  )
}
