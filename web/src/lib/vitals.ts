// Core Web Vitals ratings (Google's thresholds) and small number formatters for speed and sizes.
// Uses: src/api/types. Used by: Speed page, its tests, Scripts page.
import type { Severity } from '@/api/types'

export type Rating = 'good' | 'needs-work' | 'poor'

/** [good up to, poor from, unit] per metric. */
export const THRESHOLDS = {
  lcp: [2500, 4000, 'ms'],
  inp: [200, 500, 'ms'],
  cls: [0.1, 0.25, ''],
  tbt: [200, 600, 'ms'],
  fcp: [1800, 3000, 'ms'],
  si: [3400, 5800, 'ms'],
} as const

export type Metric = keyof typeof THRESHOLDS

export function rate(metric: Metric, value: number | null | undefined): Rating | null {
  if (value === null || value === undefined || Number.isNaN(value)) return null
  const [good, poor] = THRESHOLDS[metric]
  if (value <= good) return 'good'
  return value > poor ? 'poor' : 'needs-work'
}

export const RATING_LABEL: Record<Rating, string> = {
  good: 'Good',
  'needs-work': 'Needs work',
  poor: 'Poor',
}

export const RATING_SEVERITY: Record<Rating, Severity> = {
  good: 'ok',
  'needs-work': 'medium',
  poor: 'critical',
}

export function formatMetric(metric: Metric, value: number): string {
  if (metric === 'cls') return value.toFixed(2)
  return value >= 1000 ? `${(value / 1000).toFixed(1)} s` : `${Math.round(value)} ms`
}

export function formatBytes(n: number): string {
  if (n >= 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`
  if (n >= 1024) return `${Math.round(n / 1024)} KB`
  return `${n} B`
}
