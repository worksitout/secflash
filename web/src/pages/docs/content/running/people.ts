// Docs pages "People and roles" (invites, what Member and Admin may do, changing a role, the log)
// and "Your account" (password, email, two-factor, recovery codes, name, sessions).
// Uses: ../types. Used by: ./index (Running SecFlash group).
import type { DocPage } from '../types'

export const USERS_PAGE: DocPage = {
  id: 'users-roles',
  label: 'People and roles',
  summary: 'Invite people, pick their role, and see who did what.',
  keywords:
    'users roles admin member invite permissions team people last admin remove log out logs',
  blocks: [
    {
      id: 'people',
      title: 'Accounts',
      level: 2,
      paras: [
        'The first account is made on the setup screen and is an admin. Everyone else joins with an invite link, and every account logs in with [[two-factor]].',
        'Invite as many people as you need. Every person sees every app. Give each person their own account, so the log says who did what.',
      ],
    },
    {
      id: 'invite',
      title: 'Invite someone',
      level: 2,
      body: [
        {
          steps: [
            'Open **Settings**, **Users**.',
            'Under **Invite someone**, pick the role, **Member** or **Admin**, and press **Create invite link**.',
            'Send the link. It is shown once, works once and expires after 7 days.',
          ],
        },
        {
          p: '**Pending invites** lists the links not used yet. **Resend** makes a new link for the same invite, also after it expired, and the old link stops working. **Revoke** stops a link at once.',
        },
      ],
    },
    {
      id: 'roles',
      title: 'What each role may do',
      level: 2,
      body: [
        { p: 'Members and admins both:' },
        {
          table: {
            head: ['Area', 'What'],
            rows: [
              ['See', 'Every app, issue, report, server, alert and the log'],
              ['Add', 'Apps, servers and projects; rename projects'],
              ['Reports', 'Start reports and re-checks, cancel and retry any report'],
              [
                'Issues',
                'Ignore, snooze, assign, add notes, reopen and mark fixed, one at a time or in bulk',
              ],
              ['Export', 'Issues, the log and reports'],
              [
                'App settings',
                'The app’s name and project, and its DKIM selectors. A server’s name',
              ],
              ['Alerts', 'Read alerts and mark them seen'],
              ['MCP', 'Their own tokens'],
              ['Account', 'Their own password, email, two-factor, recovery codes and sessions'],
            ],
          },
        },
        { p: 'Admins also:' },
        {
          table: {
            head: ['Area', 'What'],
            rows: [
              ['Delete', 'Apps, servers, projects and reports'],
              ['Pending apps', 'Approve or reject apps added over [[MCP]]'],
              ['Monitoring', 'Pause and resume an app, change the timings on Schedules'],
              [
                'App settings',
                'Schedule and ports, Pages to scan, Scan scope, Repo and repo scope, API files, Load test defaults, Test login, Danger zone',
              ],
              ['Servers', 'A server’s SSH port and audit schedule'],
              ['Users', 'Invites, roles, logging someone out, removing someone'],
              ['Integrations', 'Every card, and showing a saved key again'],
              ['Alerts', 'Which kinds of alerts are made, and what each channel gets'],
              [
                'MCP',
                'Everyone’s tokens, the defaults, answering Ask first requests, the danger zone',
              ],
              [
                'Settings',
                'General (backups and data retention), Notifications, Advanced (image scans, report PDFs, the metrics endpoint, leaked keys) and Trash',
              ],
            ],
          },
        },
        { p: 'In the dashboard, a part for admins shows “Admins only” to a member.' },
        {
          p: 'To show a saved key again, an admin types a current authenticator code. The key hides after 30 seconds, and the log records who saw which key.',
        },
      ],
    },
    {
      id: 'change-role',
      title: 'Change a role, log out, remove',
      level: 2,
      paras: ['In **Settings**, **Users**, each row has the role, **Log out** and **Remove**.'],
      list: [
        'Any admin can make a member an admin or an admin a member. The last admin stays an admin.',
        '**Log out** ends every session the person has. Their MCP tokens keep working; revoke those under **Settings**, **MCP**.',
        '**Remove** ends their sessions and revokes their MCP tokens.',
      ],
    },
    {
      id: 'activity',
      title: 'Who did what',
      level: 2,
      paras: [
        'Each entry in **Settings**, **Logs** names the person who did it, also when their coding agent did it through their MCP [[token]]. Filter the log by type, by who (people, SecFlash or the AI assistant), by person, by app and by text. **Export** downloads the filtered log as CSV or JSON.',
      ],
    },
  ],
}

export const ACCOUNT_PAGE: DocPage = {
  id: 'your-account',
  label: 'Your account',
  summary:
    'Change your password or email, move two-factor to a new phone, see where you are logged in.',
  keywords:
    'account password email change two-factor 2fa phone authenticator recovery codes name sessions forgot',
  blocks: [
    {
      id: 'where',
      title: 'Where it is',
      level: 2,
      paras: ['Everything here is under **Settings**, **Account**.'],
    },
    {
      id: 'password',
      title: 'Change your password',
      level: 2,
      paras: [
        'In the **Password** card, press **Change password**, type the current password and the new one (12 characters or more), then press **Change password**. Every other [[session]] is logged out.',
        'A password that appeared in a public data breach is refused. SecFlash checks this at Have I Been Pwned with the first 5 characters of the password’s SHA-1 hash (a scrambled form of it), so the password itself stays on your server.',
        'If you forgot the password, press **Forgot password?** on the login page and set a new one with one of your [[recovery code|recovery codes]].',
      ],
    },
    {
      id: 'email',
      title: 'Change your email',
      level: 2,
      paras: [
        'In the **Email** card, press **Change email**, type the new address and your password, and press **Send link**. SecFlash sends a link to the new address, and your email changes when you open the link in a browser where you are logged in. The link works once, for an hour, and SecFlash sends up to 3 an hour.',
        'Note: if email is not set up in **Integrations**, a code from your authenticator app confirms the change in place of the link.',
      ],
    },
    {
      id: 'two-factor',
      title: 'Move two-factor to a new phone',
      level: 2,
      body: [
        {
          steps: [
            'In **Two-factor login**, press **Move to a new phone**.',
            'Type your password and a code from the app you use now.',
            'Scan the new QR code with the [[authenticator app]] on the new phone, type its 6-digit code and press **Move two-factor**.',
            'Save the new recovery codes. The old app’s codes and the old recovery codes stop working.',
          ],
        },
        {
          p: '[[Two-factor]] is always on. If you lost the old phone, log in with a recovery code in place of the 6-digit code, then move two-factor.',
        },
      ],
    },
    {
      id: 'recovery-codes',
      title: 'Recovery codes',
      level: 2,
      paras: [
        '**New recovery codes** makes ten new one-time codes and turns the old ones off. SecFlash asks for your password or a current authenticator code first.',
      ],
    },
    {
      id: 'name',
      title: 'Name',
      level: 2,
      paras: [
        '**Name** is what teammates see in place of your email on issues you are assigned to or wrote a note on.',
      ],
    },
    {
      id: 'sessions',
      title: 'Sessions',
      level: 2,
      paras: [
        '**Sessions** lists where you are logged in: the browser and system, the address it was last used from and when. The one you are using is marked. Log out any other session with **Log out**, or all others with **Log out other sessions**. A session lasts 14 days.',
      ],
    },
    {
      id: 'wrong-codes',
      title: 'Wrong passwords and codes',
      level: 2,
      paras: [
        'A wrong password or code on any of these screens counts like a failed login. After 5 in 15 minutes, your account and your [[IP address]] wait 15 minutes.',
      ],
    },
  ],
}
