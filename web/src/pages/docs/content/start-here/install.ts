// Docs page "Install": one command (install.sh) puts SecFlash on a server or on your own computer.
// What you need, the steps, the address you open, the admin account, running it on a computer and
// the one-shot scan that needs no install. Fixed fields only (no body), so ../../install.test reads all of it.
// Uses: ../types. Used by: ./index (Start here group), ../../install.test.
import type { DocPage } from '../types'

/** Run in the SecFlash folder, after git clone. A server puts sudo in front. */
const INSTALL = `cd secflash
./install.sh`

/** The one-shot scan (infra/docker/oneshot.Dockerfile): no install, nothing saved. */
const ONE_SCAN = `docker build -f infra/docker/oneshot.Dockerfile -t secflash-oneshot .
docker run --rm secflash-oneshot https://example.com`

export const INSTALL_PAGE: DocPage = {
  id: 'install',
  label: 'Install',
  summary: 'One command puts SecFlash on a server or on your own computer.',
  keywords:
    'install setup server vps local own computer laptop desktop pc mac macos windows wsl linux docker desktop localhost domain memory ram admin account first run two-factor recovery codes one scan',
  blocks: [
    {
      id: 'what-you-need',
      title: 'What you need',
      level: 2,
      list: [
        'A server or your own computer with a 64-bit Intel or AMD processor, running Linux, Windows with [[WSL 2]], or macOS.',
        '4 GB of memory for [[Docker]], 6 GB if you run ZAP scans, and about 20 GB of free disk.',
        'Docker. On an Ubuntu server the installer sets it up for you. On Windows and on a Mac, install Docker Desktop and start it first, and give it that memory under **Settings**, **Resources**.',
        'Git and a [[terminal]]. On Windows, switch on WSL integration for your Ubuntu in Docker Desktop, run every command in the Ubuntu terminal and keep the SecFlash folder inside WSL.',
        'For a server: [[port|ports]] 80 and 443 open, and best a [[domain name]] pointed at it with an [[A record]]. Without a domain you open the dashboard at the server’s own address, or keep it private behind an [[SSH]] tunnel.',
        'If your domain’s [[DNS]] is at Cloudflare, switch the proxy off for this record (the grey cloud). SecFlash needs that to get its [[certificate]].',
      ],
    },
    {
      id: 'steps',
      title: 'Install',
      level: 2,
      steps: [
        'Open a terminal on a server or your own computer. For a server, connect to it over SSH.',
        'Get the code with `git clone` and the repository’s address, which is in the README.',
        'Run the two lines below. On a server, put `sudo` in front of `./install.sh`.',
        'Answer its one question. On a server it asks for your domain, for example `secflash.example.com`; press Enter to install without one, and it asks how you want to open the dashboard. On Windows and on a Linux desktop it asks whether to install for this computer only; press Enter for yes. On a Mac it asks nothing.',
        'The installer writes a file named `.env` in the folder and says so. It holds the secrets your install runs on. Copy its contents into your password manager now.',
        'Wait for the build. The first one takes the longest. It ends with “SecFlash is running” and the address to open.',
        'Open that address and create the admin account. [Your first report](/docs/quickstart) takes it from there.',
      ],
      list: [
        'To choose yourself, add `--local` (this computer only) or `--server` after `./install.sh`.',
        'If the installer stops with an error, fix what it names and run it again. Running it twice is safe: it keeps your `.env`.',
        'If the server already hosts another website, the installer prints one line to add to that site’s web server, so both can share the server.',
      ],
      code: INSTALL,
    },
    {
      id: 'address',
      title: 'The address you open',
      level: 2,
      defs: [
        [
          'A server with a domain',
          '`https://<your domain>`. SecFlash gets the certificate itself on the first start. To keep the dashboard off the public internet, see [Reaching the dashboard](/docs/reach-dashboard).',
        ],
        [
          'A server without a domain',
          'At the server’s address: `https://<server address>`. The first page load can take a minute while the certificate is made, and it renews itself every few days. Private: the installer prints an `ssh` command and an address. Run the command on your own computer, leave it open, and open the address in your browser.',
        ],
        [
          'Your own computer',
          '`https://secflash.localhost`. The first time, your browser warns about the certificate, because it was made on your computer for this name. Accept it for this site. The dashboard opens on this computer only.',
        ],
      ],
    },
    {
      id: 'admin-account',
      title: 'Create the admin account',
      level: 2,
      paras: ['The page **Set up SecFlash** asks for three things, one after the other.'],
      steps: [
        'An email and a password of 12 characters or more. Press **Continue**.',
        'Two-factor login. Scan the QR code with an [[authenticator app]] (or type the key shown beside it), enter the **Code from the app** and press **Create account**. [[Two-factor]] is required for every account.',
        'Ten [[recovery code|recovery codes]], shown once. Press **Copy all**, store them, then press **Done**. A recovery code signs you in when you have lost your phone, and it is what **Forgot password?** on the login page asks for.',
      ],
    },
    {
      id: 'on-a-computer',
      title: 'On your own computer',
      level: 2,
      list: [
        'If another program on your computer holds port 80 or 443, the installer tells you and the address is `https://secflash.localhost:8443`.',
        'Chrome, Edge and Firefox find `secflash.localhost` without any setup. If your browser can’t find it, add the line `127.0.0.1 secflash.localhost` to your [[hosts file]].',
        'Uptime checks, scheduled reports and alerts run while the computer is on and awake and Docker is running. A scheduled report that came due while it was off runs once when the computer is back.',
        'Add your sites by their public address, as on a server: your deployed site or a [[preview deployment]].',
        'Attack-style checks go out from your own internet address. Your host’s [[firewall]] can block that address after a ZAP scan or a load test.',
        'Stop SecFlash with `docker compose stop` and start it again with `docker compose start`, both in the SecFlash folder. Your data stays. Docker Desktop can start when you log in (its **General** settings). For a new version, see [Update SecFlash](/docs/update).',
      ],
      note: {
        tone: 'danger',
        title: 'For SecFlash’s own development only',
        text: 'The switch SECFLASH_DEV_ALLOW_LOCAL lets scans reach local addresses. It exists for SecFlash’s own tests. Never set it on an install: the installer and SecFlash itself refuse to start with it.',
      },
    },
    {
      id: 'one-scan',
      title: 'One scan without installing',
      level: 2,
      paras: [
        'To check one site once, with no dashboard and no account, run the two commands below in the repository folder.',
        'It runs seven checks that only read: security headers, certificate and domain expiry, email records, DNS hygiene, exposed files, admin panels and [[CORS]]. It prints each issue with its code, why it matters and the steps to fix it. Nothing is saved.',
      ],
      list: ['Add `--format json` or `--format markdown` to print the report in that form.'],
      code: ONE_SCAN,
    },
  ],
}
