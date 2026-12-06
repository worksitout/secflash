// The Scanning group of the docs, in sidebar order, and the slug of the host-block page that the
// New report pop-up and the report link to.
// Uses: the page files of this folder. Used by: content/index (Scanning group),
// LoadTestFirewallNote, content.test.ts.
import type { DocPage } from '../types'
import { APP_COPIES_PAGE } from './appCopies'
import { ATTACK_SCANS_PAGE } from './attackScans'
import { CHECKS_PAGE } from './checks'
import { CLOUD_ACCOUNTS_PAGE } from './cloudAccounts'
import { CODE_SCAN_PAGE } from './codeScan'
import { CONNECT_REPO_PAGE } from './connectRepo'
import { DEPENDENCY_RISK_PAGE } from './dependencyRisk'
import { EVERY_CHECK_PAGE } from './everyCheck'
import { HOST_BLOCK_DOC } from './hostBlocks'
import { SCAN_TIME_PAGE } from './scanTime'
import { SCHEDULES_PAGE } from './schedules'
import { SCOPE_PAGE } from './scope'

export { HOST_BLOCK_PAGE } from './hostBlocks'

export const SCANNING_PAGES: DocPage[] = [
  CHECKS_PAGE,
  CODE_SCAN_PAGE,
  CONNECT_REPO_PAGE,
  DEPENDENCY_RISK_PAGE,
  CLOUD_ACCOUNTS_PAGE,
  SCOPE_PAGE,
  ATTACK_SCANS_PAGE,
  HOST_BLOCK_DOC,
  APP_COPIES_PAGE,
  SCHEDULES_PAGE,
  EVERY_CHECK_PAGE,
  SCAN_TIME_PAGE,
]
