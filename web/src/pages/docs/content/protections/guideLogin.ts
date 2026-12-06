// Docs page "Guides: logging in to the server": one folded guide per tool that guards SSH (SSH
// keys only, fail2ban, CrowdSec, Tailscale, WireGuard), with the commands of core/protections.py.
// Block ids are the tools' ids on the Protections page (core/protection_catalogue.py).
// Uses: the DocPage type. Used by: ./index (Protections group).
import type { DocPage } from '../types'

export const GUIDE_LOGIN_PAGE: DocPage = {
  id: 'guide-login',
  label: 'Guides: logging in to the server',
  summary: 'Turn off SSH passwords, block the guessers, or take SSH off the internet.',
  keywords:
    'ssh keys only password fail2ban crowdsec bouncer tailscale wireguard wg0 tunnel ufw openssh ban brute force',
  blocks: [
    {
      id: 'login',
      title: 'Logging in to the server',
      level: 2,
      paras: [
        'The commands are for Debian and Ubuntu. Commands that start with `cd /opt/secflash` assume SecFlash is installed in that folder.',
        'Keep your current [[SSH]] session open while you change how SSH is reached, and test a new login in a second window before you close it.',
        'One of fail2ban and CrowdSec is enough, and one of Tailscale and WireGuard. [Which one to pick](/docs/which-protection) compares each pair.',
      ],
    },
    {
      id: 'sshkeys',
      title: 'SSH keys only',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. It is a setting of the SSH server.' },
        {
          p: 'With password logins off, nobody gets in by guessing a password. An [[SSH key]] is far too long to guess.',
        },
        {
          p: '1. Check that you can already log in with a key. If not, run `ssh-copy-id user@203.0.113.10` on your own computer, with your user and your server’s address.',
        },
        {
          p: '2. Turn password login off and reload SSH. Keep this session open until a new login with the key works.',
        },
        {
          code: String.raw`printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/10-secflash-keys-only.conf && sudo sshd -t && sudo systemctl reload ssh`,
        },
        {
          p: 'Verify asks the SSH server which login methods it offers, without trying a password. On the server SecFlash runs on it also reads the setting itself.',
        },
      ],
    },
    {
      id: 'fail2ban',
      title: 'fail2ban',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. About 30 MB of memory.' },
        {
          p: 'Every public server gets login guesses all day. fail2ban blocks an address for a while after a few failed logins.',
        },
        { p: '1. Install it and start it at boot:' },
        { code: 'sudo apt install -y fail2ban && sudo systemctl enable --now fail2ban' },
        { p: '2. Turn it on for SSH. The last part of the command prints its status.' },
        {
          code: String.raw`printf '[sshd]\nenabled = true\n' | sudo tee /etc/fail2ban/jail.d/sshd.local >/dev/null && sudo systemctl restart fail2ban && sudo fail2ban-client status sshd`,
        },
        {
          p: 'Verify confirms that fail2ban is installed and running. Installed and stopped reads Needs attention.',
        },
      ],
    },
    {
      id: 'crowdsec',
      title: 'CrowdSec',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. About 150 MB of memory.' },
        {
          p: 'CrowdSec does what fail2ban does and adds a shared list of addresses that attacked other servers, so known attackers are blocked before they try you. It has two parts: CrowdSec decides who is attacking, and its firewall bouncer does the blocking.',
        },
        { p: '1. Start CrowdSec next to SecFlash:' },
        {
          code: `cd /opt/secflash && (grep -q '^COMPOSE_PROFILES=' .env || echo 'COMPOSE_PROFILES=' | sudo tee -a .env >/dev/null) && sudo sed -i -E '/^COMPOSE_PROFILES=/{/[=,]crowdsec(,|$)/!{s/=$/=crowdsec/;t;s/$/,crowdsec/}}' .env && sudo docker compose up -d crowdsec`,
        },
        { p: '2. Install the firewall bouncer:' },
        {
          code: 'curl -s https://install.crowdsec.net | sudo sh && sudo apt install -y crowdsec-firewall-bouncer-nftables',
        },
        { p: '3. Give the bouncer a key and point it at CrowdSec:' },
        {
          code: `cd /opt/secflash && KEY=$(sudo docker compose exec -T crowdsec cscli bouncers add host-firewall -o raw) && sudo sed -i -e "s|^api_key:.*|api_key: $KEY|" -e 's|^api_url:.*|api_url: http://127.0.0.1:8180/|' /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml && sudo systemctl restart crowdsec-firewall-bouncer`,
        },
        {
          p: 'Verify confirms that both parts are running. One part alone reads Needs attention.',
        },
        {
          p: 'Note: on Debian 12, run `sudo apt install rsyslog` first, so that `/var/log/auth.log` exists.',
        },
      ],
    },
    {
      id: 'tailscale',
      title: 'Tailscale',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: free plan, for personal use.' },
        {
          p: 'Tailscale makes a private network between your own devices. Once SSH answers on that network alone, there is nothing for an attacker to connect to from the internet. You need an account at Tailscale, the company that connects your devices.',
        },
        {
          p: '1. Install it on the server and join your account. Open the link the command prints.',
        },
        { code: 'curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up' },
        {
          p: '2. Install Tailscale on your own computer too, and check that SSH to the server’s Tailscale address works.',
        },
        { p: '3. Close SSH to the internet and allow it on the Tailscale network:' },
        {
          code: 'sudo ufw allow in on tailscale0 to any port 22 proto tcp && sudo ufw delete allow 22/tcp',
        },
        {
          p: 'Verify reads On when Tailscale is running and SSH has stopped answering from the internet. If it reads Off, [the public SSH rule](/docs/guide-login#public-rule) is still there.',
        },
      ],
    },
    {
      id: 'wireguard',
      title: 'WireGuard',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free.' },
        {
          p: 'WireGuard is built into Linux. It does the same job as Tailscale with no account and more setup: you make the keys and the settings yourself, on the server and on your own computer.',
        },
        { p: '1. Install it:' },
        { code: 'sudo apt install -y wireguard' },
        {
          p: '2. Make the keys and the settings for the interface `wg0` on both sides. The steps are at [www.wireguard.com/quickstart](https://www.wireguard.com/quickstart/).',
        },
        {
          p: '3. After SSH over the tunnel works, close SSH to the internet and allow it on `wg0`:',
        },
        {
          code: 'sudo ufw allow in on wg0 to any port 22 proto tcp && sudo ufw delete allow 22/tcp',
        },
        {
          p: 'Verify reads On when SSH has stopped answering from the internet. Your WireGuard keys stay unread. If it reads Off, [the public SSH rule](/docs/guide-login#public-rule) is still there.',
        },
      ],
    },
    {
      id: 'public-rule',
      title: 'Remove the public SSH rule',
      level: 2,
      paras: [
        'The last command of the Tailscale and WireGuard guides ends with `sudo ufw delete allow 22/tcp`. That removes the SSH rule the [ufw guide](/docs/guide-server#ufw) adds. If you opened SSH with another rule, list the rules with `sudo ufw status numbered` and delete each one for port 22 by its number, for example `sudo ufw delete 3`. The numbers change after a delete, so list them again before the next one.',
        'When that rule also holds ports 80 and 443, as in `sudo ufw allow proto tcp from any to any port 22,80,443`, allow those two again first:',
      ],
      code: 'sudo ufw allow proto tcp from any to any port 80,443',
    },
  ],
}
