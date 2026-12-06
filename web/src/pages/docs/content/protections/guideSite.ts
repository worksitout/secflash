// Docs page "Guides: your site from outside": one folded guide per tool that sits in front of a
// site (Cloudflare, Arcjet, Turnstile, Coraza) and per outside service that tells you when
// everything is down (Healthchecks.io, UptimeRobot). Block ids are the tools' ids on the
// Protections page (core/protection_catalogue.py).
// Uses: the DocPage type. Used by: ./index (Protections group).
import type { DocPage } from '../types'

export const GUIDE_SITE_PAGE: DocPage = {
  id: 'guide-site',
  label: 'Guides: your site from outside',
  summary: 'Set up a shield in front of your site, a bot check on forms and an outside alarm.',
  keywords:
    'cloudflare arcjet turnstile coraza caddy owasp waf bot fight mode rate limit captcha healthchecks uptimerobot heartbeat',
  blocks: [
    {
      id: 'site',
      title: 'Your site from outside',
      level: 2,
      paras: [
        'These four stand between visitors and your app. Cloudflare and Coraza are a [[WAF|web firewall]], Arcjet and Turnstile stop bots. [Which one to pick](/docs/which-protection#web-firewall) compares them.',
      ],
    },
    {
      id: 'cloudflare',
      title: 'Cloudflare',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: free plan.' },
        {
          p: 'Visitors reach Cloudflare first. It blocks common attacks, absorbs floods of traffic and passes the rest on to your server.',
        },
        {
          steps: [
            'Create an account at [dash.cloudflare.com/sign-up](https://dash.cloudflare.com/sign-up) and add your domain.',
            'At your [[registrar]], change the [[name servers]] to the two Cloudflare gives you.',
            'Check that the site’s [[DNS]] record is set to **Proxied**, then switch on **Bot Fight Mode** under **Security**, **Settings**.',
          ],
        },
        {
          p: 'Every report looks for a web firewall in front of each site. The card reads On when every active app has one.',
        },
        {
          p: 'Note: Bot Fight Mode can also block SecFlash’s heavier checks. [When a host blocks the scanner](/docs/host-firewall-blocks) has the fix.',
        },
      ],
    },
    {
      id: 'arcjet',
      title: 'Arcjet',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: free plan.' },
        {
          p: 'Arcjet is a library you add to your app’s code. It limits how often one visitor can call a route and turns away bots and fake sign-ups.',
        },
        {
          steps: [
            'Create an account and a key at [console.arcjet.com](https://console.arcjet.com/).',
            'Add Arcjet’s library to your app and protect the routes you choose. Start with sign-in, sign-up and any route that costs you money per call, such as one that calls an AI model.',
          ],
        },
        {
          p: 'The install command for your framework is at [docs.arcjet.com](https://docs.arcjet.com/).',
        },
      ],
    },
    {
      id: 'turnstile',
      title: 'Turnstile',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: free plan.' },
        {
          p: 'Turnstile is Cloudflare’s human check, one most people never notice. It stops scripts from filling in your login, sign-up and contact forms. It works on any site, behind Cloudflare or not.',
        },
        {
          steps: [
            'Create a Turnstile widget in the Cloudflare dashboard (account: [dash.cloudflare.com/sign-up](https://dash.cloudflare.com/sign-up)). You get a site key and a secret key.',
            'Add the widget to the form with the site key.',
            'On your server, check the answer of each form with the secret key. This step is what stops a script that posts the form directly.',
          ],
        },
        {
          p: 'The code for steps 2 and 3 is at [developers.cloudflare.com/turnstile/get-started](https://developers.cloudflare.com/turnstile/get-started/).',
        },
      ],
    },
    {
      id: 'coraza',
      title: 'Coraza',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free.' },
        {
          p: 'Coraza is a web firewall that runs inside the Caddy web server on your own server. It blocks requests that look like attacks, using the [[OWASP]] Core Rule Set, and your traffic stays on your server.',
        },
        { p: '1. Build Caddy with the Coraza plugin. This needs `xcaddy`.' },
        { code: 'xcaddy build --with github.com/corazawaf/coraza-caddy/v2' },
        {
          p: '2. Add `coraza_waf` with the OWASP Core Rule Set to your Caddyfile, as the plugin’s README shows: [github.com/corazawaf/coraza-caddy](https://github.com/corazawaf/coraza-caddy)',
        },
        { p: '3. Read what it blocks for a week and loosen the rules that hit real visitors.' },
      ],
    },
    {
      id: 'told',
      title: 'Being told',
      level: 2,
      paras: [
        'Two outside services that still reach you when your server, or SecFlash on it, is down. They cover different things, so use both.',
      ],
    },
    {
      id: 'healthchecks',
      title: 'Healthchecks.io',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: free plan.' },
        {
          p: 'Healthchecks.io is an outside service that expects a signal every few minutes and alerts you when the signal stops. It sits outside your server, so it still reaches you when the server, or SecFlash on it, is down.',
        },
        {
          steps: [
            'Create an account at [healthchecks.io](https://healthchecks.io/) and one check. Set its period to 5 minutes and its grace time to 10 minutes.',
            'Copy the check’s ping address.',
            'In SecFlash, open **Integrations** from the menu under your name, open the **Healthchecks.io** card, paste the address, press **Save**, then **Test**.',
          ],
        },
        {
          p: 'SecFlash then sends the signal every 5 minutes. The card on the Protections page reads On when the address is saved. [When SecFlash itself is down](/docs/secflash-down) has more.',
        },
      ],
    },
    {
      id: 'uptimerobot',
      title: 'UptimeRobot',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: free plan, with a check every 5 minutes.' },
        {
          p: 'UptimeRobot checks your sites from its own network. SecFlash’s uptime check runs on your server, so a second check from another network also notices a problem with that server’s own connection.',
        },
        {
          steps: [
            'Create an account at [dashboard.uptimerobot.com/sign-up](https://dashboard.uptimerobot.com/sign-up/).',
            'Add your site’s address.',
          ],
        },
        { p: 'More at [uptimerobot.com](https://uptimerobot.com/).' },
      ],
    },
  ],
}
