// The Protections group of the docs, in sidebar order: the Protections page, the tool guides (one
// folded guide per tool, by where the tool sits) and the page that compares tools doing one job.
// Uses: the page files in this folder. Used by: content/index (Protections group).
import type { DocPage } from '../types'
import { GUIDE_CODE_PAGE, GUIDE_DATA_PAGE } from './guideData'
import { GUIDE_LOGIN_PAGE } from './guideLogin'
import { GUIDE_SERVER_PAGE } from './guideServer'
import { GUIDE_SITE_PAGE } from './guideSite'
import { PROTECTIONS_PAGE } from './page'
import { WHICH_PROTECTION_PAGE } from './which'

export const PROTECTION_PAGES: DocPage[] = [
  PROTECTIONS_PAGE,
  GUIDE_SITE_PAGE,
  GUIDE_LOGIN_PAGE,
  GUIDE_SERVER_PAGE,
  GUIDE_DATA_PAGE,
  GUIDE_CODE_PAGE,
  WHICH_PROTECTION_PAGE,
]
