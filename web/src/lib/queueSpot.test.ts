// Tests for the queue words: ordinals, the rough wait always saying "about" (or "under a
// minute"), and the place alone when there is no estimate.
// Uses: vitest, lib/queueSpot. Used by: `pnpm test`.
import { aboutTime, ordinal, queueSpotText } from './queueSpot'

describe('queue spot words', () => {
  it('writes ordinals', () => {
    expect([1, 2, 3, 4, 11, 12, 13, 21, 22, 103].map(ordinal)).toEqual([
      '1st',
      '2nd',
      '3rd',
      '4th',
      '11th',
      '12th',
      '13th',
      '21st',
      '22nd',
      '103rd',
    ])
  })

  it('rounds the wait and never sounds exact', () => {
    expect(aboutTime(20)).toBe('under a minute')
    expect(aboutTime(61)).toBe('about 2 min')
    expect(aboutTime(360)).toBe('about 6 min')
    expect(aboutTime(3 * 3600)).toBe('about 3 h')
  })

  it('says the place, and the wait when there is one', () => {
    expect(queueSpotText(3, 340)).toBe('3rd in queue, done in about 6 min')
    expect(queueSpotText(1, 30)).toBe('Next in queue, done in under a minute')
    expect(queueSpotText(2, null)).toBe('2nd in queue')
    expect(queueSpotText(null, 30)).toBe('')
  })
})
