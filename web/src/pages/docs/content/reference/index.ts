// The Reference category: its pages in sidebar order. content/index puts the glossary after
// Limits and numbers.
// Uses: the page files in this folder. Used by: content/index.
import type { DocPage } from '../types'
import { DATA_PAGE } from './dataLeaving'
import { FAQ_PAGE } from './faq'
import { ISSUE_CODES_DOC } from './issueCodes'
import { LIMITS_PAGE } from './limits'
import { ENV_SETTINGS_PAGE, SETTINGS_PAGE } from './settings'
import { WHATS_INSIDE_PAGE } from './whatsInside'

export const REFERENCE_PAGES: DocPage[] = [
  ISSUE_CODES_DOC,
  DATA_PAGE,
  SETTINGS_PAGE,
  ENV_SETTINGS_PAGE,
  LIMITS_PAGE,
  FAQ_PAGE,
  WHATS_INSIDE_PAGE,
]
