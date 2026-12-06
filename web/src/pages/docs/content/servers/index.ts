// The Servers group of the docs, in sidebar order: the audit's checks, turning the inside checks
// on, the hardening score, the host watch and its detections, the updates and backup watch, the
// malware watch, image notices, tunnels to the dashboard, and the fix guide.
// Uses: the page files in this folder. Used by: content/index (Servers group).
import type { DocPage } from '../types'
import { SERVER_CHECKS_PAGE, SERVER_INSIDE_PAGE } from './checks'
import { SERVER_FIXES_PAGE } from './fixes'
import { DETECTIONS_PAGE, HOST_WATCH_PAGE } from './hostWatch'
import { MALWARE_WATCH_PAGE } from './malwareWatch'
import { REACH_DASHBOARD_PAGE } from './reach'
import { SERVER_SCORE_PAGE } from './score'
import { IMAGE_NOTICES_PAGE, UPDATES_BACKUP_PAGE } from './watch'

export const SERVER_PAGES: DocPage[] = [
  SERVER_CHECKS_PAGE,
  SERVER_INSIDE_PAGE,
  SERVER_SCORE_PAGE,
  HOST_WATCH_PAGE,
  DETECTIONS_PAGE,
  UPDATES_BACKUP_PAGE,
  MALWARE_WATCH_PAGE,
  IMAGE_NOTICES_PAGE,
  REACH_DASHBOARD_PAGE,
  SERVER_FIXES_PAGE,
]
