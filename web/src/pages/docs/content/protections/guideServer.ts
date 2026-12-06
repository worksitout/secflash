// Docs page "Guides: the server and its containers": one folded guide per tool for the server
// itself (automatic security updates, ufw, AIDE, Lynis, Falco) and its containers (Diun, Docker
// Bench), with the commands of core/protections.py and core/protection_catalogue.py. Block ids are
// the tools' ids on the Protections page.
// Uses: the DocPage type. Used by: ./index (Protections group).
import type { DocPage } from '../types'

export const GUIDE_SERVER_PAGE: DocPage = {
  id: 'guide-server',
  label: 'Guides: the server and its containers',
  summary: 'Automatic updates, a firewall, a file watch and audits for the server and for Docker.',
  keywords:
    'unattended-upgrades automatic security updates ufw firewall aide lynis falco diun docker bench containers image',
  blocks: [
    {
      id: 'server',
      title: 'The server itself',
      level: 2,
      paras: [
        'The commands are for Debian and Ubuntu. Commands that start with `cd /opt/secflash` assume SecFlash is installed in that folder.',
      ],
    },
    {
      id: 'patches',
      title: 'Automatic security updates',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. The package is unattended-upgrades.' },
        {
          p: 'It installs security fixes for the system every day. Out-of-date software is the most common way a small server gets broken into.',
        },
        {
          code: 'sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades',
        },
        { p: 'Answer Yes when the second command asks.' },
        {
          p: 'Verify confirms that the updates are installed and switched on. After that the [updates and backup watch](/docs/updates-backup-watch) reads them every 6 hours. It alerts when the updates are turned off, when their last good run is more than 3 days ago, and when a security update or a reboot has been waiting for more than 7 days.',
        },
      ],
    },
    {
      id: 'ufw',
      title: 'ufw',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free.' },
        {
          p: 'ufw is a [[firewall]]. It blocks everything coming in except the ports you allow, so a service you forgot about stays out of reach.',
        },
        {
          p: '1. Allow what you need first: SSH and the web ports. Change 22 if SSH uses another port.',
        },
        { code: 'sudo ufw allow 22/tcp && sudo ufw allow proto tcp from any to any port 80,443' },
        {
          p: '2. Block everything else coming in and switch it on. On an SSH session it asks before it does.',
        },
        { code: 'sudo ufw default deny incoming && sudo ufw enable' },
        {
          p: '3. Let SSH in from the address you are connected from, and no other. Keep this session open until a new login works. If your address changes later, your host’s web console still gets you in: allow the new address there. A tunnel, such as [WireGuard or Tailscale](/docs/guide-login), avoids this.',
        },
        {
          code: 'sudo ufw allow from "${SSH_CLIENT%% *}" to any port 22 proto tcp && sudo ufw delete allow 22/tcp',
        },
        {
          p: 'Verify confirms that ufw is switched on, and the server audit reports risky ports that answer from the internet.',
        },
        {
          p: 'Note: ports that Docker publishes go around ufw. Close those in your Compose file: remove the `ports` line, or bind the port to `127.0.0.1`.',
        },
      ],
    },
    {
      id: 'aide',
      title: 'AIDE',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free.' },
        {
          p: 'A break-in almost always changes files. AIDE records how the system files look today and shows later which ones are different.',
        },
        { p: '1. Install it:' },
        { code: 'sudo apt install -y aide' },
        {
          p: '2. Record how the system files look now. This takes a few minutes. Say yes when it asks to put the new list in place.',
        },
        { code: 'sudo aideinit' },
        { p: 'Verify confirms that AIDE is installed and has its list of files.' },
        {
          p: 'Note: the [file watch](/docs/server-first-audit#file-watch) in SecFlash’s server audit is on from the first audit, with or without this install.',
        },
      ],
    },
    {
      id: 'lynis',
      title: 'Lynis',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free.' },
        {
          p: 'Lynis runs several hundred checks of the system’s settings and ends with a list of what to tighten and a [[hardening]] score.',
        },
        { code: 'sudo apt install -y lynis && sudo lynis audit system' },
        {
          p: 'On the server SecFlash runs on, the server audit already runs Lynis for you and shows the score on the **Hardening audit** card. Install it yourself on your other servers.',
        },
        { p: 'More at [cisofy.com/lynis](https://cisofy.com/lynis/).' },
      ],
    },
    {
      id: 'falco',
      title: 'Falco',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. A few hundred MB of memory.' },
        {
          p: 'Falco watches what programs do while they run. It flags a shell opened inside a container, a password file being read and similar events, at the moment they happen. It is the deepest look on this list and the heaviest, so it fits a server with memory to spare.',
        },
        {
          p: 'The install differs per system. Follow Falco’s own guide: [falco.org/docs/getting-started](https://falco.org/docs/getting-started/)',
        },
      ],
    },
    {
      id: 'containers',
      title: 'Containers',
      level: 2,
      paras: [
        'A [[container]] stays on the image version you started it with, and old images carry known holes.',
      ],
    },
    {
      id: 'diun',
      title: 'Diun',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. About 40 MB of memory.' },
        {
          p: 'Diun checks once a day whether the images SecFlash runs have a newer release, and tells you.',
        },
        {
          p: '1. Give Diun its token for SecFlash. The command does nothing when `.env` already has one.',
        },
        {
          code: `cd /opt/secflash && (grep -q '^DIUN_WEBHOOK_TOKEN=' .env || echo "DIUN_WEBHOOK_TOKEN=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)" | sudo tee -a .env >/dev/null) && sudo docker compose up -d api`,
        },
        { p: '2. Start Diun:' },
        {
          code: `cd /opt/secflash && (grep -q '^COMPOSE_PROFILES=' .env || echo 'COMPOSE_PROFILES=' | sudo tee -a .env >/dev/null) && sudo sed -i -E '/^COMPOSE_PROFILES=/{/[=,]diun(,|$)/!{s/=$/=diun/;t;s/$/,diun/}}' .env && sudo docker compose up -d diun`,
        },
        {
          p: 'Verify confirms that Diun is running. Each newer image then becomes a **Newer container image** alert and a row on the server’s page. [Container image notices](/docs/image-notices) has the detail.',
        },
      ],
    },
    {
      id: 'dockerbench',
      title: 'Docker Bench',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free.' },
        {
          p: 'Docker Bench is Docker’s own script. It checks the running Docker and its containers against good practice and prints the result of each check. SecFlash reads your Dockerfiles and Compose files, so the two together cover the files and the running system.',
        },
        {
          code: 'git clone https://github.com/docker/docker-bench-security.git\ncd docker-bench-security\nsudo sh docker-bench-security.sh',
        },
        {
          p: 'Run it again after you change how Docker is set up. The checks are explained at [github.com/docker/docker-bench-security](https://github.com/docker/docker-bench-security).',
        },
      ],
    },
  ],
}
