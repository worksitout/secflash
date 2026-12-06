// The Protections page's list for the demo, copied from core/protection_catalogue.py as the API
// sends it (GET /api/protections) but without the state fields: demo/fixtures/protections-page
// sets those.
// Uses: api/schema. Used by: demo/fixtures/protections-page.
import type { components } from '@/api/schema'

type Page = components['schemas']['ProtectionsPage']
export type StateField =
  | 'state'
  | 'state_label'
  | 'detail'
  | 'parts'
  | 'checked_at'
  | 'checkable'
  | 'checking'
export type ToolSeed = Omit<Page['tools'][number], StateField>

export const CATEGORY_SEED: Page['categories'] = [
 {
  "id": "site",
  "name": "Your site from outside",
  "protects": "site"
 },
 {
  "id": "login",
  "name": "Logging in to the server",
  "protects": "server"
 },
 {
  "id": "server",
  "name": "The server itself",
  "protects": "server"
 },
 {
  "id": "containers",
  "name": "Containers",
  "protects": "server"
 },
 {
  "id": "data",
  "name": "Your data",
  "protects": "server"
 },
 {
  "id": "code",
  "name": "Your code and repo",
  "protects": "repo"
 },
 {
  "id": "email",
  "name": "Email and domain",
  "protects": "domain"
 },
 {
  "id": "told",
  "name": "Being told",
  "protects": ""
 }
]

export const TOOL_SEED: ToolSeed[] = [
 {
  "id": "cloudflare",
  "category": "site",
  "name": "Cloudflare",
  "by": "Shield in front of the site",
  "sentence": "Filters bad traffic and floods before they reach your server.",
  "what": "Visitors reach Cloudflare first. It blocks common attacks, absorbs floods and passes the rest on to your site.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "Create an account and add your domain.",
    "cmd": ""
   },
   {
    "label": "At your registrar, change the name servers to the two Cloudflare gives you.",
    "cmd": ""
   },
   {
    "label": "Check the site's DNS record is set to Proxied, then switch on Bot Fight Mode under Security, Settings.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Create account",
   "url": "https://dash.cloudflare.com/sign-up"
  },
  "link": {
   "label": "Cloudflare plans",
   "url": "https://www.cloudflare.com/plans/"
  },
  "after": "Every report looks for a shield in front of each site, and Issues tells you when one is missing.",
  "alternative": null,
  "logo": "cloudflare",
  "icon": "firewall"
 },
 {
  "id": "arcjet",
  "category": "site",
  "name": "Arcjet",
  "by": "Protection inside your app",
  "sentence": "Rate limits, bot blocking and sign-up protection, added in your app's code.",
  "what": "A library you add to your app. It limits how often one visitor can call a route and turns away bots and fake sign-ups.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "Create an account and a key in the Arcjet console.",
    "cmd": ""
   },
   {
    "label": "Add Arcjet's library to your app and protect the routes you choose. The docs have a guide for each framework.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Create account",
   "url": "https://console.arcjet.com/"
  },
  "link": {
   "label": "Arcjet docs",
   "url": "https://docs.arcjet.com/"
  },
  "after": "",
  "alternative": {
   "id": "turnstile",
   "name": "Turnstile"
  },
  "logo": "",
  "icon": "firewall"
 },
 {
  "id": "turnstile",
  "category": "site",
  "name": "Turnstile",
  "by": "Bot check on forms, by Cloudflare",
  "sentence": "A quiet human check for login, sign-up and contact forms.",
  "what": "Takes the place of a CAPTCHA puzzle with a check most people never notice. It stops scripts from filling in your forms.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "Create a Turnstile widget in the Cloudflare dashboard. You get a site key and a secret key.",
    "cmd": ""
   },
   {
    "label": "Add the widget to the form with the site key.",
    "cmd": ""
   },
   {
    "label": "On your server, check the answer of each form with the secret key.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Create account",
   "url": "https://dash.cloudflare.com/sign-up"
  },
  "link": {
   "label": "Turnstile docs",
   "url": "https://developers.cloudflare.com/turnstile/get-started/"
  },
  "after": "",
  "alternative": null,
  "logo": "cloudflare",
  "icon": "firewall"
 },
 {
  "id": "coraza",
  "category": "site",
  "name": "Coraza",
  "by": "Web firewall on your own server",
  "sentence": "Blocks requests that look like attacks, using the OWASP rule set.",
  "what": "For a site with no shield in front. It runs inside the Caddy web server. Give it time to tune: out of the box it can block real visitors.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Build Caddy with the Coraza plugin (this needs xcaddy)",
    "cmd": "xcaddy build --with github.com/corazawaf/coraza-caddy/v2"
   },
   {
    "label": "Add coraza_waf with the OWASP Core Rule Set to your Caddyfile, as the plugin's README shows.",
    "cmd": ""
   },
   {
    "label": "Read what it blocks for a week and loosen the rules that hit real visitors.",
    "cmd": ""
   }
  ],
  "account": null,
  "link": {
   "label": "Coraza for Caddy",
   "url": "https://github.com/corazawaf/coraza-caddy"
  },
  "after": "",
  "alternative": null,
  "logo": "",
  "icon": "firewall"
 },
 {
  "id": "sshkeys",
  "category": "login",
  "name": "SSH keys only",
  "by": "A setting on the server",
  "sentence": "Nobody gets in by guessing a password, because passwords are switched off.",
  "what": "A key is far too long to guess. Add your own key first, then switch passwords off.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Turn password login off, then reload SSH (keep this session open until a new key login works)",
    "cmd": "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' | sudo tee /etc/ssh/sshd_config.d/10-secflash-keys-only.conf && sudo sshd -t && sudo systemctl reload ssh"
   }
  ],
  "account": null,
  "link": {
   "label": "OpenSSH manual",
   "url": "https://man.openbsd.org/sshd_config"
  },
  "after": "SecFlash checks it is on: it asks the server from the internet which login methods it offers.",
  "alternative": null,
  "logo": "",
  "icon": "login"
 },
 {
  "id": "fail2ban",
  "category": "login",
  "name": "fail2ban",
  "by": "Bans addresses that keep failing to log in",
  "sentence": "After a few failed logins, that address is blocked for a while.",
  "what": "Every public server is guessed at all day. fail2ban reads the login log and blocks the guessers.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Install fail2ban and start it at boot",
    "cmd": "sudo apt install -y fail2ban && sudo systemctl enable --now fail2ban"
   },
   {
    "label": "Turn the SSH jail on, then check it",
    "cmd": "printf '[sshd]\\nenabled = true\\n' | sudo tee /etc/fail2ban/jail.d/sshd.local >/dev/null && sudo systemctl restart fail2ban && sudo fail2ban-client status sshd"
   }
  ],
  "account": null,
  "link": {
   "label": "fail2ban",
   "url": "https://github.com/fail2ban/fail2ban"
  },
  "after": "SecFlash checks it is installed and running.",
  "alternative": {
   "id": "crowdsec",
   "name": "CrowdSec"
  },
  "logo": "",
  "icon": "firewall"
 },
 {
  "id": "crowdsec",
  "category": "login",
  "name": "CrowdSec",
  "by": "Bans addresses known to attack others",
  "sentence": "Like fail2ban, plus a shared list of addresses that attacked other servers.",
  "what": "Blocks known attackers before they try you. Two parts run: one decides, the other blocks.",
  "cost": "free",
  "memory": "150 MB",
  "steps": [
   {
    "label": "Start CrowdSec (it reads the SSH log and decides who is attacking)",
    "cmd": "cd /opt/secflash && (grep -q '^COMPOSE_PROFILES=' .env || echo 'COMPOSE_PROFILES=' | sudo tee -a .env >/dev/null) && sudo sed -i -E '/^COMPOSE_PROFILES=/{/[=,]crowdsec(,|$)/!{s/=$/=crowdsec/;t;s/$/,crowdsec/}}' .env && sudo docker compose up -d crowdsec"
   },
   {
    "label": "Install the firewall bouncer on the host (it does the blocking)",
    "cmd": "curl -s https://install.crowdsec.net | sudo sh && sudo apt install -y crowdsec-firewall-bouncer-nftables"
   },
   {
    "label": "Give the bouncer a key and point it at CrowdSec",
    "cmd": "cd /opt/secflash && KEY=$(sudo docker compose exec -T crowdsec cscli bouncers add host-firewall -o raw) && sudo sed -i -e \"s|^api_key:.*|api_key: $KEY|\" -e 's|^api_url:.*|api_url: http://127.0.0.1:8180/|' /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml && sudo systemctl restart crowdsec-firewall-bouncer"
   }
  ],
  "account": null,
  "link": {
   "label": "CrowdSec docs",
   "url": "https://docs.crowdsec.net/"
  },
  "after": "SecFlash checks both parts are running.",
  "alternative": {
   "id": "fail2ban",
   "name": "fail2ban"
  },
  "logo": "",
  "icon": "firewall"
 },
 {
  "id": "tailscale",
  "category": "login",
  "name": "Tailscale",
  "by": "Private network for your own devices",
  "sentence": "SSH answers only to your own devices, not to the internet.",
  "what": "With SSH off the public internet, there is nothing for an attacker to knock on. The free plan is for personal use.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "Install Tailscale with its own script, then join your account (open the link it prints)",
    "cmd": "curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up"
   },
   {
    "label": "After SSH over Tailscale works, close SSH to the internet (allow it on tailscale0 only)",
    "cmd": "sudo ufw allow in on tailscale0 to any port 22 proto tcp && sudo ufw delete allow 22/tcp"
   }
  ],
  "account": {
   "label": "Create account",
   "url": "https://login.tailscale.com/start"
  },
  "link": {
   "label": "Tailscale docs",
   "url": "https://tailscale.com/docs"
  },
  "after": "SecFlash checks that SSH no longer answers from the internet.",
  "alternative": {
   "id": "wireguard",
   "name": "WireGuard"
  },
  "logo": "tailscale",
  "icon": "firewall"
 },
 {
  "id": "wireguard",
  "category": "login",
  "name": "WireGuard",
  "by": "Private network you run yourself",
  "sentence": "The same idea as Tailscale, with no account and more setup.",
  "what": "A small VPN built into Linux. You make the keys and the config on the server and on your own computer.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Install WireGuard",
    "cmd": "sudo apt install -y wireguard"
   },
   {
    "label": "After the tunnel works, close SSH to the internet (allow it on wg0 only)",
    "cmd": "sudo ufw allow in on wg0 to any port 22 proto tcp && sudo ufw delete allow 22/tcp"
   }
  ],
  "account": null,
  "link": {
   "label": "WireGuard quick start",
   "url": "https://www.wireguard.com/quickstart/"
  },
  "after": "SecFlash checks that SSH no longer answers from the internet.",
  "alternative": {
   "id": "tailscale",
   "name": "Tailscale"
  },
  "logo": "wireguard",
  "icon": "firewall"
 },
 {
  "id": "patches",
  "category": "server",
  "name": "Automatic security updates",
  "by": "unattended-upgrades",
  "sentence": "Installs security fixes for the system every day.",
  "what": "Out-of-date software is the most common way a small server gets broken into.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Install and switch on",
    "cmd": "sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
   }
  ],
  "account": null,
  "link": {
   "label": "Debian wiki",
   "url": "https://wiki.debian.org/UnattendedUpgrades"
  },
  "after": "SecFlash alerts if it is turned off, stops running, or leaves updates or a restart waiting.",
  "alternative": null,
  "logo": "",
  "icon": "hosting"
 },
 {
  "id": "ufw",
  "category": "server",
  "name": "ufw",
  "by": "Firewall that blocks what is not needed",
  "sentence": "Only the ports you chose answer. A forgotten service stays out of reach.",
  "what": "Blocks everything coming in except what you allow. Ports that Docker publishes go around ufw, so check those in your Compose file.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Allow what you need first: SSH and the web ports (change 22 if SSH uses another port)",
    "cmd": "sudo ufw allow 22/tcp && sudo ufw allow proto tcp from any to any port 80,443"
   },
   {
    "label": "Block everything else coming in, then switch it on (it asks first when you are on SSH)",
    "cmd": "sudo ufw default deny incoming && sudo ufw enable"
   },
   {
    "label": "Let SSH in from the address you are connected from, and no other. Keep this session open until a new login works. If your address changes, your host's web console still gets you in: allow the new address there. A tunnel (WireGuard, Tailscale) avoids this",
    "cmd": "sudo ufw allow from \"${SSH_CLIENT%% *}\" to any port 22 proto tcp && sudo ufw delete allow 22/tcp"
   }
  ],
  "account": null,
  "link": {
   "label": "ufw manual",
   "url": "https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html"
  },
  "after": "SecFlash checks it is switched on, and the server audit flags risky ports that answer from the internet.",
  "alternative": null,
  "logo": "",
  "icon": "firewall"
 },
 {
  "id": "aide",
  "category": "server",
  "name": "AIDE",
  "by": "Notices files that changed",
  "sentence": "Compares system files with a known-good list and tells you which changed.",
  "what": "A break-in almost always changes files. AIDE records how they look today and shows what is different later.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Install AIDE",
    "cmd": "sudo apt install -y aide"
   },
   {
    "label": "Record how the system files look now (this takes a few minutes; say yes when it asks to put the new list in place)",
    "cmd": "sudo aideinit"
   }
  ],
  "account": null,
  "link": {
   "label": "AIDE",
   "url": "https://aide.github.io/"
  },
  "after": "SecFlash checks it is installed and has its list of files.",
  "alternative": null,
  "logo": "",
  "icon": "hosting"
 },
 {
  "id": "lynis",
  "category": "server",
  "name": "Lynis",
  "by": "Hardening audit with a score",
  "sentence": "Several hundred checks of the system's settings, with a list of what to tighten.",
  "what": "You run it when you want and read its suggestions at the end.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Install it and run an audit",
    "cmd": "sudo apt install -y lynis && sudo lynis audit system"
   }
  ],
  "account": null,
  "link": {
   "label": "Lynis",
   "url": "https://cisofy.com/lynis/"
  },
  "after": "On the server SecFlash runs on, the server audit runs Lynis for you and lists what it found.",
  "alternative": null,
  "logo": "",
  "icon": "hosting"
 },
 {
  "id": "falco",
  "category": "server",
  "name": "Falco",
  "by": "Watches what programs do",
  "sentence": "Flags a shell opened inside a container, a password file being read, and the like.",
  "what": "The deepest look and the heaviest. Best on a server with memory to spare.",
  "cost": "free",
  "memory": "a few hundred MB",
  "steps": [
   {
    "label": "Follow Falco's install guide for your system.",
    "cmd": ""
   }
  ],
  "account": null,
  "link": {
   "label": "Falco getting started",
   "url": "https://falco.org/docs/getting-started/"
  },
  "after": "",
  "alternative": null,
  "logo": "falco",
  "icon": "firewall"
 },
 {
  "id": "diun",
  "category": "containers",
  "name": "Diun",
  "by": "Notices about newer images",
  "sentence": "Tells you when an image you run has a newer release.",
  "what": "Containers stay on the version you started them with, and old images carry known holes.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Give Diun its token for SecFlash (skips itself when there is one)",
    "cmd": "cd /opt/secflash && (grep -q '^DIUN_WEBHOOK_TOKEN=' .env || echo \"DIUN_WEBHOOK_TOKEN=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)\" | sudo tee -a .env >/dev/null) && sudo docker compose up -d api"
   },
   {
    "label": "Start Diun",
    "cmd": "cd /opt/secflash && (grep -q '^COMPOSE_PROFILES=' .env || echo 'COMPOSE_PROFILES=' | sudo tee -a .env >/dev/null) && sudo sed -i -E '/^COMPOSE_PROFILES=/{/[=,]diun(,|$)/!{s/=$/=diun/;t;s/$/,diun/}}' .env && sudo docker compose up -d diun"
   }
  ],
  "account": null,
  "link": {
   "label": "Diun",
   "url": "https://crazymax.dev/diun/"
  },
  "after": "Each newer image becomes a SecFlash alert.",
  "alternative": null,
  "logo": "",
  "icon": "package"
 },
 {
  "id": "dockerbench",
  "category": "containers",
  "name": "Docker Bench",
  "by": "Checks how Docker itself is set up",
  "sentence": "Docker's own script that checks the daemon and the running containers against good practice.",
  "what": "It goes with what SecFlash reads in your Dockerfiles and Compose files: this one looks at the running Docker.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Download it and run it",
    "cmd": "git clone https://github.com/docker/docker-bench-security.git\ncd docker-bench-security\nsudo sh docker-bench-security.sh"
   }
  ],
  "account": null,
  "link": {
   "label": "Docker Bench",
   "url": "https://github.com/docker/docker-bench-security"
  },
  "after": "",
  "alternative": null,
  "logo": "docker",
  "icon": "firewall"
 },
 {
  "id": "restic",
  "category": "data",
  "name": "restic",
  "by": "Nightly encrypted backups",
  "sentence": "A copy of SecFlash's database, encrypted and kept on another machine.",
  "what": "If the server is lost, everything on it goes too: apps, issues, settings and saved keys. restic is free. The place it sends to has its own price: see Backblaze B2 and Hetzner Storage Box.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Set up restic and the Storage Box once (full steps in infra/backup/README.md)",
    "cmd": "sudo apt-get install -y restic && cd /opt/secflash && cp infra/backup/backup.env.example infra/backup/backup.env"
   },
   {
    "label": "Run one backup by hand",
    "cmd": "cd /opt/secflash && sudo ./infra/backup/backup.sh"
   },
   {
    "label": "Turn on the nightly timer",
    "cmd": "sudo cp /opt/secflash/infra/backup/secflash-backup.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now secflash-backup.timer"
   }
  ],
  "account": null,
  "link": {
   "label": "restic",
   "url": "https://restic.net/"
  },
  "after": "SecFlash alerts if the last good backup gets too old. The Server page has a restore test.",
  "alternative": null,
  "logo": "",
  "icon": "database"
 },
 {
  "id": "b2",
  "category": "data",
  "name": "Backblaze B2",
  "by": "A place to send backups",
  "sentence": "Storage on another company's machines. The first 10 GB are free.",
  "what": "SecFlash's backups are small, so the free amount is usually enough.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "Create an account and a private bucket.",
    "cmd": ""
   },
   {
    "label": "Create an application key for the bucket. restic's docs show how to point a repository at Backblaze B2: set it as RESTIC_REPOSITORY in infra/backup/backup.env.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Create account",
   "url": "https://www.backblaze.com/sign-up/cloud-storage"
  },
  "link": {
   "label": "B2 pricing",
   "url": "https://www.backblaze.com/cloud-storage/pricing"
  },
  "after": "Once restic sends there, the backup alert covers it.",
  "alternative": {
   "id": "storagebox",
   "name": "Hetzner Storage Box"
  },
  "logo": "backblaze",
  "icon": "firewall"
 },
 {
  "id": "storagebox",
  "category": "data",
  "name": "Hetzner Storage Box",
  "by": "A place to send backups",
  "sentence": "Storage at Hetzner for a few euros a month. Simple when your server is already there.",
  "what": "The one paid entry on this page, listed because it is the least setup for a Hetzner server.",
  "cost": "paid",
  "memory": "",
  "steps": [
   {
    "label": "Order a Storage Box at Hetzner.",
    "cmd": ""
   },
   {
    "label": "Turn on SSH access for it and put its address in infra/backup/backup.env.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Order a Storage Box",
   "url": "https://www.hetzner.com/storage/storage-box/"
  },
  "link": {
   "label": "Storage Box docs",
   "url": "https://docs.hetzner.com/storage/storage-box/"
  },
  "after": "Once restic sends there, the backup alert covers it.",
  "alternative": {
   "id": "b2",
   "name": "Backblaze B2"
  },
  "logo": "hetzner",
  "icon": "firewall"
 },
 {
  "id": "dependabot",
  "category": "code",
  "name": "Dependabot",
  "by": "GitHub",
  "sentence": "Opens a pull request when a package you use has a security fix.",
  "what": "SecFlash tells you a package has a hole. Dependabot hands you the fix.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "In the repo on GitHub, open Settings, then Advanced Security.",
    "cmd": ""
   },
   {
    "label": "Enable Dependabot alerts and Dependabot security updates.",
    "cmd": ""
   }
  ],
  "account": null,
  "link": {
   "label": "Dependabot quickstart",
   "url": "https://docs.github.com/en/code-security/getting-started/dependabot-quickstart-guide"
  },
  "after": "SecFlash reads this setting in every repo linked to your GitHub connection, and Cloud lists a repo where it is off.",
  "alternative": {
   "id": "renovate",
   "name": "Renovate"
  },
  "logo": "dependabot",
  "icon": "firewall"
 },
 {
  "id": "renovate",
  "category": "code",
  "name": "Renovate",
  "by": "Mend",
  "sentence": "Like Dependabot, with more control, and it also works on GitLab and Bitbucket.",
  "what": "A good pick when your code lives outside GitHub, or you want updates grouped.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Install the Renovate app and pick the repos it may read.",
    "cmd": ""
   },
   {
    "label": "Merge the Configure Renovate pull request it opens, which adds its settings.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Install Renovate",
   "url": "https://github.com/apps/renovate"
  },
  "link": {
   "label": "Renovate docs",
   "url": "https://docs.renovatebot.com/"
  },
  "after": "",
  "alternative": {
   "id": "dependabot",
   "name": "Dependabot"
  },
  "logo": "renovate",
  "icon": "firewall"
 },
 {
  "id": "pushprotect",
  "category": "code",
  "name": "Push protection",
  "by": "GitHub secret scanning",
  "sentence": "GitHub refuses a push that contains a key, before it lands in the repo.",
  "what": "Included for public repos. Private repos need GitHub Secret Protection, a paid add-on.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "In the repo on GitHub, open Settings, then Advanced Security.",
    "cmd": ""
   },
   {
    "label": "Enable Secret Protection, then enable Push protection.",
    "cmd": ""
   }
  ],
  "account": null,
  "link": {
   "label": "Push protection on GitHub",
   "url": "https://docs.github.com/en/code-security/secret-scanning/enabling-secret-scanning-features/enabling-push-protection-for-your-repository"
  },
  "after": "SecFlash reads this setting in every repo linked to your GitHub connection, and Cloud lists a repo where it is off.",
  "alternative": {
   "id": "gitleaks",
   "name": "Gitleaks hook"
  },
  "logo": "github",
  "icon": "firewall"
 },
 {
  "id": "gitleaks",
  "category": "code",
  "name": "Gitleaks hook",
  "by": "Stops a key before you commit it",
  "sentence": "A check on your own computer that refuses a commit with a key in it.",
  "what": "Free everywhere, private repos included. Each developer sets it up once per repo.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "With the pre-commit tool installed, add this to .pre-commit-config.yaml in the repo",
    "cmd": "repos:\n  - repo: https://github.com/gitleaks/gitleaks\n    rev: v8.24.2\n    hooks:\n      - id: gitleaks"
   },
   {
    "label": "Move to the newest release and switch the hook on",
    "cmd": "pre-commit autoupdate && pre-commit install"
   }
  ],
  "account": null,
  "link": {
   "label": "Gitleaks",
   "url": "https://github.com/gitleaks/gitleaks"
  },
  "after": "",
  "alternative": {
   "id": "pushprotect",
   "name": "Push protection"
  },
  "logo": "",
  "icon": "repo"
 },
 {
  "id": "dmarc",
  "category": "email",
  "name": "DMARC reports",
  "by": "Postmark",
  "sentence": "A weekly summary of who sends email in your domain's name.",
  "what": "A DMARC record tells mail servers what to do with fakes. The reports show whether your own mail passes before you make the rule strict.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Enter your email address and your domain.",
    "cmd": ""
   },
   {
    "label": "Add the DMARC record it gives you to your DNS.",
    "cmd": ""
   }
  ],
  "account": null,
  "link": {
   "label": "Postmark DMARC",
   "url": "https://dmarc.postmarkapp.com/"
  },
  "after": "Every report reads your DMARC record from public DNS, and Issues tells you when it is missing or has no report address.",
  "alternative": null,
  "logo": "",
  "icon": "email"
 },
 {
  "id": "dnssec",
  "category": "email",
  "name": "DNSSEC",
  "by": "A setting at your registrar",
  "sentence": "Signs your domain's records, so nobody can answer for it with fakes.",
  "what": "One switch at most registrars and DNS providers.",
  "cost": "free",
  "memory": "",
  "steps": [
   {
    "label": "Open the domain at your DNS provider and turn on DNSSEC.",
    "cmd": ""
   },
   {
    "label": "If your registrar is a different company, copy the DS record across to it.",
    "cmd": ""
   }
  ],
  "account": null,
  "link": {
   "label": "How DNSSEC works",
   "url": "https://www.cloudflare.com/learning/dns/dnssec/how-dnssec-works/"
  },
  "after": "Every report reads it from public DNS.",
  "alternative": null,
  "logo": "",
  "icon": "domain"
 },
 {
  "id": "healthchecks",
  "category": "told",
  "name": "Healthchecks.io",
  "by": "An alert when the whole server goes silent",
  "sentence": "An outside service that expects a signal every few minutes and alerts when it stops.",
  "what": "It sits outside your server, so it still speaks up when the server, or SecFlash on it, is down. The free plan is enough.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "Create an account and one check.",
    "cmd": ""
   },
   {
    "label": "Paste the check's address in Integrations, Server, Healthchecks.io.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Create account",
   "url": "https://healthchecks.io/"
  },
  "link": {
   "label": "Healthchecks.io docs",
   "url": "https://healthchecks.io/docs/"
  },
  "after": "SecFlash sends the signal every few minutes.",
  "alternative": null,
  "logo": "",
  "icon": "channel"
 },
 {
  "id": "uptimerobot",
  "category": "told",
  "name": "UptimeRobot",
  "by": "Uptime checks from another network",
  "sentence": "Checks your sites from outside your own server, every 5 minutes on the free plan.",
  "what": "A second pair of eyes on another network, so a problem with your server's own connection still gets noticed.",
  "cost": "tier",
  "memory": "",
  "steps": [
   {
    "label": "Create an account and add your site's address.",
    "cmd": ""
   }
  ],
  "account": {
   "label": "Create account",
   "url": "https://dashboard.uptimerobot.com/sign-up/"
  },
  "link": {
   "label": "UptimeRobot",
   "url": "https://uptimerobot.com/"
  },
  "after": "",
  "alternative": null,
  "logo": "",
  "icon": "channel"
 }
]
