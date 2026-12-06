// The Connecting and automation category: its pages in sidebar order, plus the two pages other
// modules name directly (the MCP page and the pen-test chain).
// Uses: the page files in this folder. Used by: content/index, PenTestChainDoc.test.
import type { DocPage } from '../types'
import { CI_PAGE } from './ci'
import { ISSUE_TRACKERS_PAGE } from './issueTrackers'
import { MCP_PAGE } from './mcp'
import { AGENT_SKILL_PAGE, MCP_CONNECT_PAGE } from './mcpConnect'
import { CHECK_AS_YOU_WRITE_PAGE } from './checkAsYouWrite'
import { PEN_TEST_PAGE } from './pentestChain'
import { SAFE_INSTALLS_PAGE } from './safeInstalls'
import { METRICS_PAGE, WEBHOOK_FORMAT_PAGE } from './webhookFormat'

export { MCP_PAGE, PEN_TEST_PAGE }

export const CONNECTING_PAGES: DocPage[] = [
  MCP_PAGE,
  MCP_CONNECT_PAGE,
  AGENT_SKILL_PAGE,
  PEN_TEST_PAGE,
  CHECK_AS_YOU_WRITE_PAGE,
  SAFE_INSTALLS_PAGE,
  CI_PAGE,
  ISSUE_TRACKERS_PAGE,
  WEBHOOK_FORMAT_PAGE,
  METRICS_PAGE,
]
