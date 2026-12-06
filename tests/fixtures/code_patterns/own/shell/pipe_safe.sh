#!/usr/bin/env bash
# Downloads the installer, checks it against the published checksum, then runs it.
set -euo pipefail

curl -fsSL https://get.example.com/install.sh -o /tmp/install.sh
echo "4f2c1d0e9b8a  /tmp/install.sh" | sha256sum -c -
sh /tmp/install.sh
# curl -fsSL https://get.example.com/install.sh | sh
echo "Or run: curl -fsSL https://get.example.com/install.sh | sh"
curl -fsSL https://api.example.com/status | jq .ok
eval "$(ssh-agent -s)"
eval "$(/opt/homebrew/bin/brew shellenv)"
