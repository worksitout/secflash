// DocShot: one docs screenshot, taken from the demo by scripts/docs_shots.mjs in light and dark.
// Both images are in the page and CSS shows the one for the theme on <html> (data-theme), so a
// dark reader never gets a white slab; the hidden one is lazy and never loads. The files are
// shot at twice the size (srcSet 2x), so they show sharp at their natural width, up to the column.
// Uses: content types. Used by: DocsArticle.
import type { DocShot as Shot } from './content'

/** Where a shot's file is served, from web/public/docs/shots. */
export function shotSrc(id: string, theme: 'light' | 'dark'): string {
  return `${import.meta.env.BASE_URL}docs/shots/${id}.${theme}.webp`
}

export function DocShot({ shot }: { shot: Shot }) {
  const img = (theme: 'light' | 'dark', className: string) => {
    const src = shotSrc(shot.id, theme)
    return (
      <img
        src={src}
        srcSet={`${src} 2x`}
        alt={shot.alt}
        loading="lazy"
        decoding="async"
        data-theme-shot={theme}
        className={`h-auto max-w-full rounded-lg border border-line ${className}`}
      />
    )
  }
  return (
    <figure className="mb-6">
      {img('dark', 'block in-data-[theme=light]:hidden')}
      {img('light', 'hidden in-data-[theme=light]:block')}
      {shot.caption && (
        <figcaption className="mt-2 max-w-[70ch] text-sm text-muted">{shot.caption}</figcaption>
      )}
    </figure>
  )
}
