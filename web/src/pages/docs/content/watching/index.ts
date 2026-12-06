// The pages of the docs group "Watching and alerts", in sidebar order: alerts, their rules,
// channels, Matrix and Google Chat, the test alert, the Alert delivery list, uptime, heartbeats for your own jobs, the site
// content watch, the DMARC reports and the outside heartbeat for SecFlash itself.
// Uses: ./alerts, ./channels, ./chatChannels, ./testAlert, ./reach, ./uptime, ./heartbeats, ./siteWatch,
// ./dmarcReports.
// Used by: content/index (the Watching and alerts group).
import type { DocPage } from '../types'
import { ALERTS_PAGE, ALERT_RULES_PAGE } from './alerts'
import { ALERT_CHANNELS_PAGE } from './channels'
import { CHAT_CHANNELS_PAGE } from './chatChannels'
import { DMARC_REPORTS_PAGE } from './dmarcReports'
import { HEARTBEATS_PAGE } from './heartbeats'
import { ALERT_REACH_PAGE } from './reach'
import { SITE_WATCH_PAGE } from './siteWatch'
import { TEST_ALERT_PAGE } from './testAlert'
import { SECFLASH_DOWN_PAGE, UPTIME_PAGE } from './uptime'

export const WATCHING_PAGES: DocPage[] = [
  ALERTS_PAGE,
  ALERT_RULES_PAGE,
  ALERT_CHANNELS_PAGE,
  CHAT_CHANNELS_PAGE,
  TEST_ALERT_PAGE,
  ALERT_REACH_PAGE,
  UPTIME_PAGE,
  HEARTBEATS_PAGE,
  SITE_WATCH_PAGE,
  DMARC_REPORTS_PAGE,
  SECFLASH_DOWN_PAGE,
]
