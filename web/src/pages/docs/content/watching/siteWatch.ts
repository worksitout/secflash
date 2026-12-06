// Docs page "Site content watch": the look every 30 minutes for a hijacked or defaced site, its
// issue codes SF-DET-601 to SF-DET-610, "This change is ours", the malware list and the timing.
// Facts follow worker/jobs/site_watch/, core/codes/site_watch.py, api/app/services/site_watch.py
// and schedules.py.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const SITE_WATCH_PAGE: DocPage = {
  id: 'site-watch',
  label: 'Site content watch',
  summary:
    'A look every 30 minutes for a phishing page, a planted form or a redirect on your site.',
  keywords:
    'site content watch hijacked defaced phishing form password card redirect script host hacked by frame meta refresh malware list urlhaus abuse.ch this change is ours baseline SITE_LIST_URL schedule',
  blocks: [
    {
      id: 'what',
      title: 'What it looks for',
      level: 2,
      body: [
        {
          p: 'The site content watch is for the day your site stops showing your content: someone broke in and left a phishing page, a form that sends passwords elsewhere, or a redirect.',
        },
        {
          p: 'Every 30 minutes it reads each active app’s home page and up to four more of the app’s pages (the ones its reports visit), the way a visitor would. It compares each page with the last look. The first look at a page records it.',
        },
        {
          p: 'What it finds are ordinary issues with the codes SF-DET-601 to SF-DET-610. Each one alerts once, when it starts, and closes by itself when the page is back as it was.',
        },
        {
          table: {
            head: ['Code', 'Finding', 'Severity', 'What was seen'],
            rows: [
              [
                'SF-DET-601',
                'New form sends passwords or card details to another site',
                'Critical',
                'A new form asks for a password or a card number and sends it to a host that is not the app’s.',
              ],
              [
                'SF-DET-602',
                'New form asks for a password or card details',
                'Medium',
                'The same kind of form, sending to the app’s own address.',
              ],
              [
                'SF-DET-603',
                'Script from a host never seen on this site',
                'Medium',
                'A script loads from a host that is new to both the watch and your reports.',
              ],
              [
                'SF-DET-604',
                'Page no longer looks like the same site',
                'Medium',
                'In one look the title changed, under a fifth of the text is still there and under a third of the layout. One of these alone is a normal deploy.',
              ],
              [
                'SF-DET-605',
                'Page sends every visitor to another site',
                'Medium',
                'The page now redirects to a host that is not the app’s.',
              ],
              [
                'SF-DET-606',
                'Page says "hacked by" at the top',
                'Critical',
                'Words like "hacked by" in the title or the top heading.',
              ],
              [
                'SF-DET-607',
                'Page looks like another brand’s sign-in page',
                'Critical',
                'The page names a bank, PayPal, Microsoft, Apple or Google at the top, asks for a password and leaves out your app’s name.',
              ],
              [
                'SF-DET-608',
                'Page is a full-size frame showing another site',
                'Medium',
                'The page has almost no content of its own and a frame as large as the window.',
              ],
              [
                'SF-DET-609',
                'Page forwards visitors to another site (meta refresh)',
                'Medium',
                'A refresh tag sends the browser to another host.',
              ],
              [
                'SF-DET-610',
                'Address is on a list of malware addresses',
                'Critical',
                'The app’s host is on the URLhaus list from abuse.ch.',
              ],
            ],
          },
        },
      ],
    },
    {
      id: 'ours',
      title: 'This change is ours',
      level: 2,
      paras: [
        'A redesign can look like a replaced page. If you made the change, open the issue and press **This change is ours**. The page as it is now becomes what later looks compare with, and the issue closes, together with the other open issues of the watch on that page.',
        'For a script host you added on purpose, mark SF-DET-603 as expected. That host is then known.',
      ],
    },
    {
      id: 'malware-list',
      title: 'The malware list',
      level: 2,
      paras: [
        'To turn on SF-DET-610, set `SITE_LIST_URL` in the `.env` file to the download address of the URLhaus list, which you get from your abuse.ch account. The list is downloaded to your server and compared there, so no request about your site leaves the server.',
      ],
    },
    {
      id: 'timing',
      title: 'Timing and what is kept',
      level: 2,
      paras: [
        'Change the timing, or turn the watch off, under **Monitoring**, **Schedules**, row **Site content watch**: every 15 or 30 minutes, 1, 3, 6 or 12 hours, or 1 day.',
        'SecFlash keeps a page’s title, hosts, counts and hashes, and leaves the page’s text where it is.',
        'Note: after a gap of more than 7 days, or after an app’s address changed, the next look records the page again as a fresh start.',
      ],
    },
  ],
}
