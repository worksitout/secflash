// Tests for lib/apiStatus: one failure is a blip, two in a row mean down, any answer means up; a
// gateway error counts as a failure; only unreachable errors are retried, at most twice.
// Uses: vitest, lib/apiStatus, api/client (ApiError). Used by: `pnpm test`.
import { ApiError } from '@/api/client'
import {
  isApiDown,
  reportApiFailure,
  reportApiOk,
  reportApiStatus,
  resetApiStatus,
  retryUnreachable,
} from './apiStatus'

beforeEach(resetApiStatus)

describe('api status', () => {
  it('is down after two failures in a row and up again after an answer', () => {
    reportApiFailure()
    expect(isApiDown()).toBe(false)
    reportApiFailure()
    expect(isApiDown()).toBe(true)
    reportApiOk()
    expect(isApiDown()).toBe(false)
  })

  it('counts 502-504 as failures but any other answer (even a 500) as reachable', () => {
    reportApiStatus(503)
    reportApiStatus(502)
    expect(isApiDown()).toBe(true)
    reportApiStatus(500)
    expect(isApiDown()).toBe(false)
    reportApiStatus(504)
    reportApiStatus(404)
    reportApiStatus(504)
    expect(isApiDown()).toBe(false)
  })

  it('retries network and gateway errors twice, never an answer', () => {
    const network = new TypeError('Failed to fetch')
    expect(retryUnreachable(0, network)).toBe(true)
    expect(retryUnreachable(1, network)).toBe(true)
    expect(retryUnreachable(2, network)).toBe(false)
    expect(retryUnreachable(0, new ApiError(503, undefined))).toBe(true)
    expect(retryUnreachable(0, new ApiError(500, undefined))).toBe(false)
    expect(retryUnreachable(0, new ApiError(404, 'no such app'))).toBe(false)
  })
})
