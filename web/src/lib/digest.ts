// The one dashboard switch for the weekly digest. Hidden for now, owner decision 2026-11-18:
// while false, Settings shows neither the digest card (Notifications) nor the opt-in (Account),
// Schedules lists no digest row and the docs have no digest text. The code,
// the API routes and the saved settings stay. The API's own switch, which stops the worker
// sending, is WEEKLY_DIGEST_ON in api/app/services/digest.py.
// Uses: nothing. Used by: pages/settings (NotificationsTab, AccountTab), pages/monitoring
// (SchedulesPage).
export const WEEKLY_DIGEST_ON: boolean = false
