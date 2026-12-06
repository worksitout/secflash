// The protections and harden steps of a server, copied from core/protections.py: what each does and
// the exact commands. Their status on the demo box is set in demo/fixtures/servers.
// Uses: nothing. Used by: demo/fixtures/servers.
export interface ProtectionSeed {
  id: string
  kind: 'protection' | 'harden'
  name: string
  what: string
  ram: string
  steps: { label: string; cmd: string }[]
  /** How to test it by hand (backups: a restore test). */
  test_steps?: { label: string; cmd: string }[]
  docs: string
  inside: boolean
  outside: boolean
  local_only: boolean
  unavailable: string
  alternative_to?: string
}

export const PROTECTIONS: ProtectionSeed[] = [
 {
  "id": "crowdsec",
  "kind": "protection",
  "name": "Ban IPs that hammer SSH (CrowdSec)",
  "what": "CrowdSec reads the SSH log and its firewall bouncer blocks addresses that keep guessing passwords or scanning. Both have to run: CrowdSec alone only decides.",
  "ram": "~150 MB",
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
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": true,
  "unavailable": ""
 },
 {
  "id": "fail2ban",
  "kind": "protection",
  "name": "Ban IPs that hammer SSH (fail2ban)",
  "what": "fail2ban reads the SSH log and bans addresses that keep failing to log in. The lighter alternative to CrowdSec: one of the two is enough. Verify checks that it is installed and its service is running.",
  "ram": "~30 MB",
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
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": false,
  "unavailable": ""
 },
 {
  "id": "rate_limit",
  "kind": "protection",
  "name": "Rate limiting",
  "what": "Slows down anyone sending too many requests to the dashboard.",
  "ram": "",
  "steps": [],
  "docs": "/docs/protections#server-page",
  "inside": false,
  "outside": false,
  "local_only": true,
  "unavailable": "Needs Caddy built with the caddy-ratelimit plugin, and SecFlash ships the official Caddy image. Logins already have their own per-address limit in the API."
 },
 {
  "id": "backups",
  "kind": "protection",
  "name": "Nightly encrypted backups (restic)",
  "what": "infra/backup/backup.sh dumps the database every night, encrypts it with restic and sends it to a Storage Box. Verify reads when the last backup finished, and the watch alerts when that gets too old.",
  "ram": "only while it runs",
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
  "test_steps": [
   {
    "label": "Restore the latest backup into a scratch folder (your live data isn't touched)",
    "cmd": "sudo bash -c 'cd /opt/secflash && set -a && . infra/backup/backup.env && set +a && rm -rf /var/tmp/secflash-restore-test && mkdir -m 700 /var/tmp/secflash-restore-test && restic restore latest --host secflash --tag nightly --target /var/tmp/secflash-restore-test'"
   },
   {
    "label": "Check the database dump is readable: this prints how many tables it holds, and anything above 0 is a pass",
    "cmd": "sudo bash -c 'cd /opt/secflash && D=$(find /var/tmp/secflash-restore-test -name secflash.dump | head -1) && test -s \"$D\" && docker compose exec -T postgres pg_restore --list < \"$D\" | grep -c \"TABLE DATA\"'"
   },
   {
    "label": "Delete the scratch folder",
    "cmd": "sudo rm -rf /var/tmp/secflash-restore-test"
   }
  ],
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": true,
  "unavailable": ""
 },
 {
  "id": "diun",
  "kind": "protection",
  "name": "Image-update alerts (Diun)",
  "what": "Diun checks once a day whether the images SecFlash runs have a newer release. SecFlash lists them here and sends each one to your alert channels. Nothing is updated by itself.",
  "ram": "~40 MB",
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
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": true,
  "unavailable": ""
 },
 {
  "id": "auto_patches",
  "kind": "harden",
  "name": "Turn on automatic security patches",
  "what": "unattended-upgrades installs Debian and Ubuntu security updates every day. The watch alerts when it is turned off, stops running, or leaves updates or a reboot waiting.",
  "ram": "",
  "steps": [
   {
    "label": "Install and switch on",
    "cmd": "sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
   }
  ],
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": false,
  "unavailable": ""
 },
 {
  "id": "ufw",
  "kind": "harden",
  "name": "Firewall (ufw)",
  "what": "ufw blocks everything coming in except the ports you allow, so a forgotten service stays out of reach. Ports that Docker publishes go around ufw: check those in your Compose file. Verify reads whether ufw is switched on.",
  "ram": "",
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
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": false,
  "unavailable": ""
 },
 {
  "id": "aide",
  "kind": "harden",
  "name": "Notice changed system files (AIDE)",
  "what": "AIDE records how the system files look today and shows which ones are different later. A break-in almost always changes files. Verify reads whether AIDE is installed and has its list.",
  "ram": "",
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
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": false,
  "unavailable": ""
 },
 {
  "id": "ssh_keys_only",
  "kind": "harden",
  "name": "SSH: keys only",
  "what": "With passwords off, bots can't guess their way in. Add your key first.",
  "ram": "",
  "steps": [
   {
    "label": "Turn password login off, then reload SSH (keep this session open until a new key login works)",
    "cmd": "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' | sudo tee /etc/ssh/sshd_config.d/10-secflash-keys-only.conf && sudo sshd -t && sudo systemctl reload ssh"
   }
  ],
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": true,
  "local_only": false,
  "unavailable": ""
 },
 {
  "id": "ssh_crypto",
  "kind": "harden",
  "name": "SSH: strong algorithms only",
  "what": "ssh-audit checks which key exchanges, ciphers and MACs the server offers; this keeps only the strong ones (OpenSSH 8.5 or newer).",
  "ram": "",
  "steps": [
   {
    "label": "Keep only strong algorithms, then reload SSH",
    "cmd": "sudo tee /etc/ssh/sshd_config.d/10-secflash-crypto.conf >/dev/null <<'EOF'\nKexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512\nCiphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr\nMACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\nEOF\nsudo sshd -t && sudo systemctl reload ssh"
   }
  ],
  "docs": "/docs/protections#server-page",
  "inside": false,
  "outside": true,
  "local_only": false,
  "unavailable": ""
 },
 {
  "id": "ssh_wireguard",
  "kind": "harden",
  "name": "Move SSH off the public internet (WireGuard)",
  "what": "SSH only answers over a WireGuard tunnel, so the internet can't reach it at all. One tunnel is enough: this or one of the alternatives.",
  "ram": "",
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
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": true,
  "local_only": false,
  "unavailable": ""
 },
 {
  "id": "ssh_tailscale",
  "kind": "harden",
  "name": "Move SSH off the public internet (Tailscale)",
  "what": "Keeps SSH and admin ports off the public internet like WireGuard, with less setup. Tailscale hosts the control service that connects your devices, so you rely on that company and need an account there.",
  "ram": "",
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
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": false,
  "unavailable": "",
  "alternative_to": "ssh_wireguard"
 },
 {
  "id": "ssh_headscale",
  "kind": "harden",
  "name": "Move SSH off the public internet (Headscale)",
  "what": "Keeps SSH and admin ports off the public internet with the Tailscale client and a self-hosted control service: you run that server yourself, with no Tailscale account. It needs an address your devices can reach.",
  "ram": "",
  "steps": [
   {
    "label": "On the box that will run Headscale: install the package (set the newest version from the releases page; Ubuntu 22.04+ or Debian 12+)",
    "cmd": "HEADSCALE_VERSION=\"0.29.7\"; HEADSCALE_ARCH=\"amd64\"; wget --output-document=headscale.deb \"https://github.com/juanfont/headscale/releases/download/v${HEADSCALE_VERSION}/headscale_${HEADSCALE_VERSION}_linux_${HEADSCALE_ARCH}.deb\" && sudo apt install ./headscale.deb"
   },
   {
    "label": "Set server_url to the address your devices will use, then restart it",
    "cmd": "sudo nano /etc/headscale/config.yaml && sudo systemctl restart headscale && sudo systemctl status headscale --no-pager"
   },
   {
    "label": "Create a user and note its ID",
    "cmd": "sudo headscale users create <USER> && sudo headscale users list"
   },
   {
    "label": "Create a sign-up key (it works once, for one hour)",
    "cmd": "sudo headscale preauthkeys create --user <USER_ID>"
   },
   {
    "label": "On the box you're protecting: install the Tailscale client and join your Headscale",
    "cmd": "curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up --login-server <YOUR_HEADSCALE_URL> --authkey <YOUR_AUTH_KEY>"
   },
   {
    "label": "After SSH over the tunnel works, close SSH to the internet (allow it on tailscale0 only)",
    "cmd": "sudo ufw allow in on tailscale0 to any port 22 proto tcp && sudo ufw delete allow 22/tcp"
   }
  ],
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": false,
  "unavailable": "",
  "alternative_to": "ssh_wireguard"
 },
 {
  "id": "ssh_nebula",
  "kind": "harden",
  "name": "Move SSH off the public internet (Nebula)",
  "what": "Keeps SSH and admin ports off the public internet. Fully self-run: you hold the certificates and run the lighthouse that helps devices find each other, with no outside service.",
  "ram": "",
  "steps": [
   {
    "label": "On your own computer, not this server: create your certificate authority and sign certificates. Keep ca.key safe and off your servers. Sign one for your lighthouse the same way (a host with a fixed public address, UDP 4242 open, am_lighthouse: true). This is the Linux amd64 download; other systems are on the releases page",
    "cmd": "curl -fsSLO https://github.com/slackhq/nebula/releases/latest/download/nebula-linux-amd64.tar.gz && tar xzf nebula-linux-amd64.tar.gz && ./nebula-cert ca -name \"My network\"\n./nebula-cert sign -name \"server\" -networks \"<SERVER_NEBULA_IP>/24\" -groups \"servers\"\n./nebula-cert sign -name \"laptop\" -networks \"<LAPTOP_NEBULA_IP>/24\" -groups \"laptop,ssh\""
   },
   {
    "label": "On this server: install Nebula and edit its config. Set your lighthouse under static_host_map and lighthouse.hosts, and add an inbound firewall rule for SSH (port: 22, proto: tcp, group: ssh): the example config has none, so closing the port without it locks you out. Put ca.crt, server.crt (as host.crt) and server.key (as host.key) in /etc/nebula",
    "cmd": "curl -fsSLO https://github.com/slackhq/nebula/releases/latest/download/nebula-linux-amd64.tar.gz && tar xzf nebula-linux-amd64.tar.gz && sudo mkdir -p /etc/nebula && sudo install -m 755 nebula /usr/local/bin/nebula && sudo curl -fsSL -o /etc/nebula/config.yml https://raw.githubusercontent.com/slackhq/nebula/master/examples/config.yml && sudo nano /etc/nebula/config.yml"
   },
   {
    "label": "Run it as a service, with Nebula's own unit file",
    "cmd": "sudo curl -fsSL -o /etc/systemd/system/nebula.service https://raw.githubusercontent.com/slackhq/nebula/master/examples/service_scripts/nebula.service && sudo systemctl daemon-reload && sudo systemctl enable --now nebula"
   },
   {
    "label": "After SSH over Nebula works, close SSH to the internet (allow it on nebula1 only)",
    "cmd": "sudo ufw allow in on nebula1 to any port 22 proto tcp && sudo ufw delete allow 22/tcp"
   }
  ],
  "docs": "/docs/protections#server-page",
  "inside": true,
  "outside": false,
  "local_only": false,
  "unavailable": "",
  "alternative_to": "ssh_wireguard"
 }
]
