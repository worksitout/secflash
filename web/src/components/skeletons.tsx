// Skeleton loaders shaped like the real cards and lists (skeletons, not spinners).
// Uses: ui/skeleton, ui/card. Used by: every page while its data loads.
import { Card } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'

export function ListSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <Card aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div
          key={i}
          className="flex items-center gap-4 border-b border-line px-5 py-3 last:border-b-0"
        >
          <Skeleton className="h-6 w-24" />
          <div className="flex-1 space-y-2">
            <Skeleton className="h-4 w-2/3" />
            <Skeleton className="h-3 w-1/3" />
          </div>
          <Skeleton className="h-4 w-28" />
        </div>
      ))}
    </Card>
  )
}

export function CardSkeleton({ lines = 3 }: { lines?: number }) {
  return (
    <Card className="space-y-3 p-5" aria-busy="true" aria-label="Loading">
      <Skeleton className="h-5 w-1/3" />
      {Array.from({ length: lines }, (_, i) => (
        <Skeleton key={i} className="h-4 w-full" />
      ))}
    </Card>
  )
}

/** A StatStrip while its numbers load: one bar of `count` cells. */
export function StripSkeleton({ count = 9 }: { count?: number }) {
  return (
    <div
      className="flex divide-x divide-line rounded-lg border border-line"
      aria-busy="true"
      aria-label="Loading"
    >
      {Array.from({ length: count }, (_, i) => (
        <div key={i} className="flex-1 space-y-1.5 px-4 py-2.5">
          <Skeleton className="h-3 w-12" />
          <Skeleton className="h-6 w-8" />
        </div>
      ))}
    </div>
  )
}

export function PageSkeleton() {
  return (
    <div className="space-y-6" aria-busy="true" aria-label="Loading">
      <Skeleton className="h-8 w-64" />
      <CardSkeleton lines={4} />
      <ListSkeleton rows={3} />
    </div>
  )
}
