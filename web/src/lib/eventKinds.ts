// Activity log groups: which event kinds belong together, for the Activity page's type filter.
// Kinds not listed here still show under "All". Uses: nothing. Used by: ActivityPage.

export const EVENT_GROUPS: { id: string; label: string; kinds: string[] }[] = [
  { id: 'scans', label: 'Reports', kinds: ['scan_started', 'recheck_started'] },
  {
    id: 'issues',
    label: 'Issues',
    kinds: [
      'new_issue',
      'issue_fixed',
      'issue_came_back',
      'issue_ignored',
      'issue_reopened',
      'issue_marked_fixed',
      'issue_marked_expected',
      'result_marked_expected',
      'result_brought_back',
      'github_issues_synced',
      'github_issues_failed',
      'github_issues_paused',
      'github_issues_resumed',
      'pr_review_done',
      'pr_review_failed',
      'pr_review_paused',
      'pr_review_resumed',
    ],
  },
  {
    id: 'alerts',
    label: 'Alerts',
    kinds: [
      'alert_fired',
      'alert_test_sent',
      'alerts_seen',
      'alert_confirmed',
      'alert_repeated',
      'drill_sent',
      'drill_confirmed',
    ],
  },
  {
    id: 'apps',
    label: 'Apps and projects',
    kinds: [
      'app_added',
      'app_approved',
      'app_removed',
      'scope_changed',
      'project_added',
      'project_removed',
    ],
  },
  {
    id: 'account',
    label: 'Account and settings',
    kinds: [
      'settings_changed',
      'setup_done',
      'login',
      'login_failed',
      'oidc_linked',
      'oidc_unlinked',
      'oidc_settings_changed',
      'invite_created',
      'invite_revoked',
      'user_joined',
      'user_removed',
      'user_role_changed',
      'recovery_code_used',
      'recovery_codes_new',
      'password_changed',
      'password_reset',
      'email_change_asked',
      'email_changed',
      'two_factor_moved',
      'session_ended',
      'mcp_token_added',
      'mcp_token_changed',
      'mcp_defaults_changed',
      'mcp_token_revoked',
      'device_login_allowed',
      'device_login_denied',
      'manage_call',
    ],
  },
]

export const ACTORS: [string, string][] = [
  ['user', 'People'],
  ['system', 'SecFlash'],
  ['mcp', 'AI assistant'],
]

export function actorLabel(actor: string): string {
  return ACTORS.find(([a]) => a === actor)?.[1] ?? actor
}
