// Docs page "Reaching the dashboard": the four tunnels that keep SSH and admin screens on a
// private network, the Tailscale steps, and what Verify shows on a tunnel row.
// Uses: the DocPage type. Used by: ./index (Servers group).
import type { DocPage } from '../types'

export const REACH_DASHBOARD_PAGE: DocPage = {
  id: 'reach-dashboard',
  label: 'Reaching the dashboard',
  summary: 'Keep SSH and the dashboard on a private network between your own devices.',
  keywords:
    'tunnel vpn wireguard tailscale headscale nebula mesh ssh private network ufw close port verify not in use',
  blocks: [
    {
      id: 'pick',
      title: 'Pick a tunnel',
      level: 2,
      body: [
        {
          p: '[[SSH]] and admin screens, the SecFlash dashboard among them, are safer when they answer on a private network between your own devices and nowhere else. Four tools make such a network, called a tunnel here. One is enough. You run the commands, and **Verify** on the server’s page confirms the result.',
        },
        {
          table: {
            head: ['Tunnel', 'Who runs what', 'Pick it when'],
            rows: [
              [
                'WireGuard',
                'You make the keys and the settings on the server and on each device. Nothing else runs.',
                'You want no account anywhere and accept setting up each device by hand.',
              ],
              [
                'Tailscale',
                'Tailscale, the company, hosts the service that connects your devices. You need an account there. The free plan is for personal use.',
                'You want it working in minutes.',
              ],
              [
                'Headscale',
                'The Tailscale app, with the connecting service run by you on a server your devices can reach.',
                'You want Tailscale’s app and no Tailscale account.',
              ],
              [
                'Nebula',
                'You hold the certificates and run the lighthouse, the machine that helps devices find each other.',
                'You want every part on your own machines.',
              ],
            ],
          },
        },
        {
          p: '[Which one to pick](/docs/which-protection#tunnel) compares Tailscale and WireGuard side by side.',
        },
      ],
    },
    {
      id: 'tailscale',
      title: 'Tailscale, the shortest path',
      level: 2,
      body: [
        {
          p: '1. Install Tailscale on the server and join your account. Open the link the command prints.',
        },
        { code: 'curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up' },
        {
          p: '2. Install Tailscale on your own computer and log in to the server over the tunnel, at the server’s Tailscale address.',
        },
        {
          p: '3. After SSH over Tailscale works, allow SSH on the tunnel and remove the public rule. Keep your current session open until a new login works.',
        },
        {
          code: 'sudo ufw allow in on tailscale0 to any port 22 proto tcp && sudo ufw delete allow 22/tcp',
        },
        {
          p: 'The second half of that command removes the SSH rule the [ufw guide](/docs/guide-server#ufw) adds. If you opened SSH with another rule, list the rules with `sudo ufw status numbered` and delete each one for port 22 by its number, for example `sudo ufw delete 3`. The numbers change after a delete, so list them again before the next one. When that rule also holds ports 80 and 443, as in `sudo ufw allow proto tcp from any to any port 22,80,443`, allow those two again first with `sudo ufw allow proto tcp from any to any port 80,443`.',
        },
        {
          p: 'For WireGuard the interface in step 3 is `wg0`, and for Nebula it is `nebula1`. The rows **Move SSH off the public internet (WireGuard)**, **(Headscale)** and **(Nebula)** on the server’s page have the full commands for each.',
        },
        {
          note: {
            tone: 'warning',
            text: 'Nebula’s example settings have no firewall rule for SSH. Add an inbound rule for port 22 before you close the public port, or you lock yourself out.',
          },
        },
      ],
    },
    {
      id: 'verify',
      title: 'What Verify shows',
      level: 2,
      paras: [
        'A tunnel row reads **On** when the tunnel is running and SSH has stopped answering from the internet. It reads **Off** when the tunnel runs while SSH still answers from the internet, or when the tunnel is installed and stopped. A tunnel you do not use reads **Not in use**.',
        'A server that joined a Headscale runs the Tailscale app, so it shows on the Tailscale row. The Headscale row is for the server that runs the connecting service.',
        'Note: on This server, Verify tests SSH from the server itself. If a firewall at your host lets in some addresses and blocks the rest, the row can still read Off.',
      ],
      links: [
        { label: 'Tailscale on Linux', url: 'https://tailscale.com/kb/1031/install-linux' },
        { label: 'Headscale install', url: 'https://headscale.net/stable/setup/install/official/' },
        { label: 'Nebula quick start', url: 'https://nebula.defined.net/docs/guides/quick-start/' },
        { label: 'WireGuard quick start', url: 'https://www.wireguard.com/quickstart/' },
      ],
    },
  ],
}
