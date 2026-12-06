// Docs page "DMARC reports": the reports mail providers send about your domain, the mailbox
// SecFlash reads them from (App settings), what the Email and domain page shows and the issue
// codes SF-EML-121 to SF-EML-123. Facts follow worker/jobs/dmarc/, core/dmarc_senders.py,
// core/codes/email.py and api/app/services/dmarc.py.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const DMARC_REPORTS_PAGE: DocPage = {
  id: 'dmarc-reports',
  label: 'DMARC reports',
  summary: 'See every service that sends mail as your domain, and which ones fail.',
  keywords:
    'dmarc reports rua aggregate mailbox imap spf dkim alignment unknown sender spoofing quarantine reject mail provider google microsoft yahoo',
  blocks: [
    {
      id: 'what',
      title: 'What the reports are',
      level: 2,
      body: [
        {
          p: 'Big mail providers such as Google, Microsoft and Yahoo send a daily report to the address in the rua part of your [[DMARC]] record. Each report lists the servers that sent mail claiming to be from your domain, how many messages each sent, and whether they passed [[SPF]] and [[DKIM]].',
        },
        {
          p: 'SecFlash reads these reports from that mailbox and shows who sends mail as your domain. You see your real services, such as your mailbox provider or newsletter tool, and servers that are not yours.',
        },
        {
          note: {
            tone: 'info',
            text: 'SecFlash keeps only the sending servers and the counts. It never stores an email address or any text of a mail.',
          },
        },
      ],
    },
    {
      id: 'mailbox',
      title: 'Set up the mailbox',
      level: 2,
      body: [
        {
          steps: [
            'Make sure your DMARC record has a rua address, for example rua=mailto:dmarc@yourdomain. SecFlash flags a record without one as SF-EML-110.',
            'Open the app, go to **App settings**, then **Email and domain**.',
            'Under **DMARC reports mailbox**, fill in the IMAP server, the port (usually 993), the user name, the password and the folder the reports arrive in.',
            'Pick how often to read it: every hour, every 6 hours or once a day.',
            'Press **Save**, then **Test the connection**. The answer shows beside the button after a few seconds.',
          ],
        },
        {
          p: 'Only admins can see or change the mailbox. The password is stored encrypted and is never shown again: to change it, press **Replace**.',
        },
        {
          p: 'SecFlash connects only over TLS and only to a public address. It opens the folder read-only, so reports stay unread in your mail program, and it never deletes a mail. It remembers which mails it has read.',
        },
        {
          p: 'Tick **Move read reports to the folder DMARC/Done** to keep the folder tidy. Reports then move to a Done folder inside it. This works only if your mail server can move mails; if it can’t, they stay where they are.',
        },
      ],
    },
    {
      id: 'page',
      title: 'What the page shows',
      level: 2,
      body: [
        {
          p: 'The DMARC reports part of the **Email and domain** page shows the last 7, 30 or 90 days:',
        },
        {
          defs: [
            [
              'Figures',
              'All messages, the share that passed DMARC, the number that failed, and how many services and unknown senders sent them.',
            ],
            ['Messages per day', 'Passed and failed messages for each day.'],
            [
              'Who sends mail as your domain',
              'One row per sender, with its messages, the share aligned for SPF and for DKIM, the share that passed DMARC, and what happened to the mail that failed.',
            ],
            ['Reports from', 'The mail providers that sent the reports, and how many each sent.'],
          ],
        },
        {
          p: 'A service is named from the name of its server, but only when that name points back to the same address, or from the domain that signed the mail with DKIM. A server with no name that never passes DMARC is an **unknown sender**.',
        },
        {
          p: '**Aligned** means the check passed for your own domain, not only for the sending service’s domain. DMARC passes when SPF or DKIM is aligned.',
        },
      ],
    },
    {
      id: 'issues',
      title: 'Issues it raises',
      level: 2,
      body: [
        {
          p: 'SecFlash looks at the last 30 days after each read. Mail that failed only because it was forwarded, for example by a mailing list, does not count.',
        },
        {
          table: {
            head: ['Code', 'Finding', 'Severity', 'When'],
            rows: [
              [
                'SF-EML-121',
                'Unknown servers send mail as your domain',
                'Medium',
                'Servers that are not a service you use sent 5 or more messages as your domain that failed SPF and DKIM.',
              ],
              [
                'SF-EML-122',
                'A service you use fails DMARC',
                'Medium',
                'Under 90% of a known service’s messages passed DMARC.',
              ],
              [
                'SF-EML-123',
                'A service signs mail with its own DKIM key',
                'Info',
                'A known service passes on SPF alone, because it signs with its own domain.',
              ],
            ],
          },
        },
        {
          p: 'Each issue closes by itself once the reports no longer show it. Untick **Alert me when an unknown server sends mail as the domain** to keep SF-EML-121 on the Issues list without an alert.',
        },
      ],
    },
  ],
}
