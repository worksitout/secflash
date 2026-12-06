// Docs page "Fix common findings": the commands for the server findings almost every server has
// (SSH passwords, automatic updates, the firewall, a database port Docker publishes), the same
// commands the server page's rows give (core/protections.py).
// Uses: the DocPage type. Used by: ./index (Servers group).
import type { DocPage } from '../types'

export const SERVER_FIXES_PAGE: DocPage = {
  id: 'server-fixes',
  label: 'Fix common findings',
  summary: 'Commands for the findings almost every server has, and how to see that a fix worked.',
  keywords:
    'ssh keys password root ufw firewall unattended-upgrades postgres redis port close fix docker compose',
  blocks: [
    {
      id: 'before',
      title: 'Before you start',
      level: 2,
      paras: [
        'Keep your current [[SSH]] session open while you change SSH or the [[firewall]], and test the change in a second window. If a change locks you out, the open session lets you undo it. Most hosts, Hetzner among them, also have a web console that works without SSH.',
        'The commands are for Debian and Ubuntu.',
      ],
    },
    {
      id: 'ssh-keys',
      title: 'SSH accepts password logins',
      level: 2,
      body: [
        {
          p: '1. Check that you can already log in with an [[SSH key]]. If not, run `ssh-copy-id user@203.0.113.10` on your own computer, with your user and your server’s address.',
        },
        {
          p: '2. Turn password login off and reload SSH. The settings go in a file of their own, so a system update leaves them alone.',
        },
        {
          code: String.raw`printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/10-secflash-keys-only.conf && sudo sshd -t && sudo systemctl reload ssh`,
        },
        { p: '3. In a second window, log in again to confirm that the key still works.' },
        {
          p: 'To stop [[root]] logging in with a password as well, add one more line the same way:',
        },
        {
          code: String.raw`printf 'PermitRootLogin prohibit-password\n' | sudo tee /etc/ssh/sshd_config.d/10-secflash-root.conf && sudo sshd -t && sudo systemctl reload ssh`,
        },
        {
          p: 'For the finding “SSH offers weak algorithms”, the row **SSH: strong algorithms only** on the server’s page has the command.',
        },
      ],
    },
    {
      id: 'updates',
      title: 'Automatic security updates are off',
      level: 2,
      body: [
        { p: 'This installs security fixes for the system every day:' },
        {
          code: 'sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades',
        },
        {
          p: 'Answer Yes when the second command asks. After that the [updates and backup watch](/docs/updates-backup-watch) alerts when the updates stop.',
        },
      ],
    },
    {
      id: 'firewall',
      title: 'No firewall, or ports you don’t use are open',
      level: 2,
      body: [
        {
          p: '1. Allow what you need first: SSH and the web ports. Change 22 if SSH uses another port. Skipping this step locks you out.',
        },
        { code: 'sudo ufw allow 22/tcp && sudo ufw allow proto tcp from any to any port 80,443' },
        {
          p: '2. Block everything else coming in and switch the firewall on. On an SSH session it asks before it does.',
        },
        { code: 'sudo ufw default deny incoming && sudo ufw enable' },
        {
          p: '3. Let SSH in from the address you are connected from, and no other. Keep this session open until a new login works. If your address changes later, your host’s web console still gets you in: allow the new address there. A tunnel, such as [WireGuard or Tailscale](/docs/guide-login), avoids this.',
        },
        {
          code: 'sudo ufw allow from "${SSH_CLIENT%% *}" to any port 22 proto tcp && sudo ufw delete allow 22/tcp',
        },
      ],
    },
    {
      id: 'docker-ports',
      title: 'A database port is open (Docker)',
      level: 2,
      body: [
        {
          p: 'Ports that Docker publishes go around ufw, so the firewall alone leaves them open. Close them in your Compose file: remove the `ports` line when only other containers use the database, or bind the [[port]] to `127.0.0.1` when you need it from the server itself.',
        },
        {
          code: '# before: open to the internet\nports: ["5432:5432"]\n# after: only this server can reach it\nports: ["127.0.0.1:5432:5432"]',
        },
        { p: 'Then apply the change:' },
        { code: 'docker compose up -d' },
      ],
    },
    {
      id: 'verify',
      title: 'Check it worked',
      level: 2,
      paras: [
        'Press **Run audit** on the server’s page. A fixed finding leaves the list, and the [hardening score](/docs/server-first-audit) goes up once Lynis sees the change.',
        'For SSH, updates and the firewall, also press **Verify** on the matching row under **Harden your setup**: **SSH: keys only**, **Turn on automatic security patches** or **Firewall (ufw)**. The row turns to **On**.',
      ],
    },
  ],
}
