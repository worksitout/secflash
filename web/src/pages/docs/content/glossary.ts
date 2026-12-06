// The glossary: each word the docs link with [[word]], in one line, and the two Glossary pages
// built from it (one section per letter, an anchor per word). A [[word]] link on any page goes to
// the word's anchor and shows its line on hover.
// Uses: ./types, ./nav (termId). Used by: ./index (Reference group), docs/inline, tests.
import { termId } from './nav'
import type { DocBlock, DocPage } from './types'

/** [word, meaning], in alphabetical order. A bracketed tail ("CSP (Content Security Policy)") is
    shown but is not part of the anchor, so [[CSP]] finds it. */
export const GLOSSARY: [string, string][] = [
  ['A record', 'The DNS entry that points a domain name at a server’s IP address'],
  [
    'Advisory',
    'A public notice that a version of a package has a hole, with the version that fixes it',
  ],
  ['API key', 'A secret text a service gives you so a program can use the service in your name'],
  [
    'Attack surface',
    'Everything of yours that can be reached from the internet: domains, subdomains, open ports, API routes',
  ],
  [
    'Attack-style check',
    'A check that sends real attacks or heavy traffic: the ZAP full scan, the load test, API testing',
  ],
  ['Authenticator app', 'A phone app that shows a new 6-digit login code every 30 seconds'],
  ['Bearer token', 'A secret sent in the Authorization header that proves who is calling'],
  ['Branch', 'A separate line of work inside a repo, such as main or a feature branch'],
  ['Brute force', 'Trying many passwords or codes until one works'],
  ['CDN', 'A network of servers that delivers your site’s files from a place near the visitor'],
  [
    'Certificate',
    'The file that proves a site is the domain it claims to be and lets the browser encrypt the connection',
  ],
  [
    'CI',
    'A service that runs commands for you each time your code changes, such as GitHub Actions',
  ],
  [
    'Container',
    'A program packed together with everything it needs, run by Docker apart from the rest of the server',
  ],
  ['Container image', 'The packed, versioned copy of a program that a container is started from'],
  ['CORS', 'The browser rule that decides which other sites may read your API’s answers'],
  ['Cron', 'The Linux scheduler that starts programs at set times'],
  [
    'CSP (Content Security Policy)',
    'A header that tells the browser which scripts and other resources a page may load',
  ],
  ['CVE', 'A public ID for one known hole, such as CVE-2024-12345'],
  ['CVSS', 'A public score from 0 to 10 for how bad a security hole is'],
  ['CWE', 'A public ID for a kind of weakness, such as CWE-79 for cross-site scripting'],
  ['Dependency', 'A package your code uses'],
  ['DKIM', 'A signature on outgoing mail that proves it came from your domain'],
  ['DMARC', 'A DNS record that tells mail servers what to do with mail that fails SPF and DKIM'],
  ['DNS', 'The system that turns a domain name into a server address'],
  [
    'DNS record',
    'One entry in a domain’s DNS settings, such as where its website or its email lives',
  ],
  ['Docker', 'A program that runs apps in closed-off boxes, each with everything it needs inside'],
  ['Domain name', 'The name people type to reach a site, such as example.com'],
  [
    'EPSS',
    'A score from 0 to 100% for how likely a known hole is to be exploited in the next 30 days',
  ],
  ['Evidence', 'What a check saw: the header value, the DNS record, the file and line'],
  ['Exploit', 'Code or steps that use a hole to break in'],
  ['False positive', 'A finding that turns out not to be a real problem'],
  ['Firewall', 'A filter that decides which connections reach a server'],
  ['Git history', 'Every saved version of a repo’s files, including lines that were later deleted'],
  ['HAR file', 'A recording of the requests a page made'],
  ['Hardening', 'Changing a server’s settings so there is less to attack'],
  ['Header', 'A line of settings sent along with a web page or a request'],
  ['Hosts file', 'A file on your computer that maps names to addresses before DNS is asked'],
  ['HSTS', 'A header that tells browsers to use HTTPS for your site every time'],
  ['IP address', 'The number that identifies a computer on the internet, such as 203.0.113.10'],
  ['KEV', 'Short for Known Exploited Vulnerabilities: the known-exploited list'],
  [
    'Known-exploited list',
    'The US agency CISA’s public list of security holes that attackers are using right now',
  ],
  ['Lockfile', 'The file that lists the exact version of every package your app installs'],
  ['Lookalike domain', 'A domain spelled almost like yours, registered to trick your users'],
  ['Malicious package', 'A package published to steal data or run an attacker’s code on install'],
  ['MCP', 'The protocol coding agents use to call tools such as SecFlash'],
  [
    'Name servers',
    'The servers that answer DNS questions for your domain; changing them moves your DNS to another company',
  ],
  [
    'NIST SP 800-53',
    'A public catalogue of security and privacy controls from NIST, the US standards institute',
  ],
  ['OAuth', 'A way to give an app access to an account without giving it the password'],
  ['OpenAPI file', 'A file that describes every operation of an API, also called a spec'],
  ['OpenID Connect (OIDC)', 'A layer on OAuth that tells an app who signed in'],
  ['OWASP', 'The foundation that publishes the Top 10 list of web app risks'],
  ['OWASP Top 10', 'A widely used list of the ten most common kinds of web security problems'],
  ['Port', 'A numbered door on a server; web traffic uses 80 and 443, a database uses its own'],
  [
    'Preview deployment',
    'A temporary copy of your site that your host builds for a branch or a pull request, at its own address',
  ],
  [
    'Prometheus',
    'A monitoring program that collects numbers from other programs and draws them over time',
  ],
  ['Pull request', 'A proposed change to a repo’s code, shown for review before it is merged'],
  ['Rate limit', 'A cap on how often something may be done in a period'],
  ['Recovery code', 'A one-time code that logs you in when you don’t have your authenticator'],
  ['Registrar', 'The company you bought your domain name from'],
  ['Repo', 'The folder that holds your app’s code and its history, usually kept on GitHub'],
  ['Restic', 'A backup program that encrypts your files before it stores them'],
  ['Root', 'The main admin account of a Linux server, which may do anything on it'],
  ['Row-level security', 'A database setting that decides which rows each user may read or change'],
  ['SBOM', 'A list of every package in an app, with versions'],
  ['Secret', 'A value that gives access: an API key, a token, a password'],
  ['Session', 'The state of being logged in, kept in a cookie'],
  ['Severity', 'How bad a finding is if it is true: critical, medium or info'],
  ['Sitemap', 'A file on a site that lists its pages for search engines'],
  ['Source map', 'A file that turns shipped JavaScript back into the original source'],
  ['SPF', 'A DNS record that lists which servers may send mail for your domain'],
  [
    'SQL injection',
    'Text from a visitor that ends up inside a database query and changes what it does',
  ],
  ['SSH', 'The protocol for logging in to a server’s command line'],
  [
    'SSH key',
    'A long secret file on your computer that logs you in over SSH in place of a password',
  ],
  [
    'SSRF (server-side request forgery)',
    'Making your server fetch an address the attacker chose, often an internal one',
  ],
  [
    'Staging copy',
    'A second copy of your app used for testing, apart from the one real visitors use',
  ],
  [
    'Status code',
    'The number a site sends back with every answer, such as 200 for fine or 500 for an error',
  ],
  ['Subdomain', 'A name in front of your domain, such as app.example.com'],
  [
    'Subdomain takeover',
    'Someone else claiming a service that one of your forgotten subdomains still points at',
  ],
  ['Sudo', 'The command that lets an account act with admin rights on a Linux server'],
  ['Terminal', 'The window where you type commands, called Terminal on Mac and Linux'],
  ['TLS', 'The encryption under HTTPS'],
  ['Token', 'A long secret text that lets a program connect in your name'],
  [
    'Two-factor',
    'Logging in with a password and a second proof, here a code from an authenticator app',
  ],
  ['TXT record', 'A DNS entry that holds a line of text, often used to prove you own a domain'],
  [
    'WAF (web application firewall)',
    'A filter in front of a site that blocks requests that look like attacks',
  ],
  ['Webhook', 'An address that receives a JSON message when something happens'],
  ['WSL 2', 'The part of Windows that runs Linux, which Docker Desktop uses'],
  [
    'XSS (cross-site scripting)',
    'Text from a visitor that ends up in a page as script and runs in other visitors’ browsers',
  ],
]

const BY_ID = new Map(GLOSSARY.map((e) => [termId(e[0]), e]))

/** The glossary entry a [[word]] link names, matched on its anchor (case and a bracketed tail
    don't matter). */
export function glossaryEntry(word: string): [string, string] | undefined {
  return BY_ID.get(termId(word))
}

function letterBlocks(entries: [string, string][]): DocBlock[] {
  const letters = new Map<string, [string, string][]>()
  for (const e of entries) {
    const l = e[0][0].toUpperCase()
    letters.set(l, [...(letters.get(l) ?? []), e])
  }
  return [...letters].map(([letter, defs]) => ({
    id: `letter-${letter.toLowerCase()}`,
    title: letter,
    level: 2 as const,
    defs,
    defIds: true,
  }))
}

/** The glossary is two pages, split between letters near the middle, so each stays under the
    docs' 1,000 words. */
const SPLIT = (() => {
  const middle = Math.ceil(GLOSSARY.length / 2)
  let at = middle
  while (at < GLOSSARY.length && GLOSSARY[at][0][0] === GLOSSARY[at - 1][0][0]) at += 1
  return at
})()
const first = GLOSSARY.slice(0, SPLIT)
const second = GLOSSARY.slice(SPLIT)
const span = (part: [string, string][]) =>
  `${part[0][0][0].toUpperCase()} to ${part[part.length - 1][0][0].toUpperCase()}`

export const GLOSSARY_PAGES: DocPage[] = [
  {
    id: 'glossary',
    label: `Glossary, ${span(first)}`,
    summary: 'Each technical word the docs use, in one line.',
    keywords: 'words terms meaning definition dictionary',
    blocks: letterBlocks(first),
  },
  {
    id: 'glossary-2',
    label: `Glossary, ${span(second)}`,
    summary: 'Each technical word the docs use, in one line.',
    keywords: 'words terms meaning definition dictionary',
    blocks: letterBlocks(second),
  },
]

const PAGE_OF = new Map(
  GLOSSARY_PAGES.flatMap((p) =>
    p.blocks.flatMap((b) => (b.defs ?? []).map(([t]) => [termId(t), p.id])),
  ),
)

/** Where a [[word]] link goes. */
export function glossaryHref(word: string): string {
  const id = termId(word)
  return `/docs/${PAGE_OF.get(id) ?? 'glossary'}#${id}`
}
