// Preview apps in the dashboard: the "Preview · expires in 5 days" tag text, who may keep one
// longer (admins, or the person who made it), and the patterns box (one per line) to the list the
// API takes. The API checks the patterns (core/preview_patterns.py); this only splits the text.
// Uses: nothing. Used by: AppAccordion, PreviewsBlock, tests.

/** "expires in 5 days", "expires tomorrow", "expires today", "expired". */
export function expiresIn(iso: string | null | undefined, now: Date = new Date()): string {
  if (!iso) return 'no expiry'
  const ms = new Date(iso).getTime() - now.getTime()
  if (ms <= 0) return 'expired'
  const days = Math.floor(ms / 86_400_000)
  if (days === 0) return 'expires today'
  if (days === 1) return 'expires tomorrow'
  return `expires in ${days} days`
}

/** The tag beside a preview's name. */
export function previewTag(app: { expires_at?: string | null }, now?: Date): string {
  return `Preview · ${expiresIn(app.expires_at, now)}`
}

/** Admins, or the person who made the preview, may keep it 7 more days. */
export function mayKeep(
  app: { created_by?: number | null },
  me: { id: number; is_admin: boolean } | undefined,
): boolean {
  if (!me) return false
  return me.is_admin || (app.created_by != null && app.created_by === me.id)
}

/** The patterns box: one per line (commas too), empty lines dropped. */
export function patternList(text: string): string[] {
  return text
    .split(/[\n,]+/)
    .map((p) => p.trim())
    .filter(Boolean)
}
