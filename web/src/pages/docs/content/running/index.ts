// The Running SecFlash group's pages in sidebar order: people and roles, your account, single
// sign-on, retention, update, backup and restore, moving server, troubleshooting, removal.
// Uses: ./people, ./signInProvider, ./dataRetention, ./upkeep, ./troubleshooting. Used by: ../index.
import type { DocPage } from '../types'
import { RETENTION_PAGE } from './dataRetention'
import { ACCOUNT_PAGE, USERS_PAGE } from './people'
import { SIGN_IN_PAGE } from './signInProvider'
import { REMOVE_PAGE, TROUBLESHOOTING_PAGE } from './troubleshooting'
import { BACKUP_PAGE, MOVE_PAGE, UPDATE_PAGE } from './upkeep'

export const RUNNING_PAGES: DocPage[] = [
  USERS_PAGE,
  ACCOUNT_PAGE,
  SIGN_IN_PAGE,
  RETENTION_PAGE,
  UPDATE_PAGE,
  BACKUP_PAGE,
  MOVE_PAGE,
  TROUBLESHOOTING_PAGE,
  REMOVE_PAGE,
]
