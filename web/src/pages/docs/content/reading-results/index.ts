// The Reading results group of the docs, in sidebar order: issues and their states, confidence,
// severity, checking a finding yourself, reports, control labels (NIST and CWE), trends, the
// inventory and its maps, its Routes and AI lists with package health, visuals,
// threats, and the three RE exposure pages.
// Uses: the page files of this folder, the DocPage type. Used by: content/index.
import type { DocPage } from '../types'
import { CONFIDENCE_PAGE, SEVERITY_PAGE } from './confidence'
import { CONTROL_LABELS_PAGE } from './controlLabels'
import { INVENTORY_PAGE } from './inventory'
import { INVENTORY_CODE_PAGE } from './inventoryCode'
import { IS_IT_REAL_PAGE } from './isItReal'
import { ISSUES_PAGE } from './issues'
import { PROTECT_MOBILE_PAGE, PROTECT_WEB_PAGE, RE_EXPOSURE_PAGE } from './reExposure'
import { REPORTS_PAGE, TRENDS_PAGE } from './reports'
import { THREATS_PAGE } from './threats'
import { VISUALS_PAGE } from './visuals'

export const RESULTS_PAGES: DocPage[] = [
  ISSUES_PAGE,
  CONFIDENCE_PAGE,
  SEVERITY_PAGE,
  IS_IT_REAL_PAGE,
  REPORTS_PAGE,
  CONTROL_LABELS_PAGE,
  TRENDS_PAGE,
  INVENTORY_PAGE,
  INVENTORY_CODE_PAGE,
  VISUALS_PAGE,
  THREATS_PAGE,
  RE_EXPOSURE_PAGE,
  PROTECT_WEB_PAGE,
  PROTECT_MOBILE_PAGE,
]
