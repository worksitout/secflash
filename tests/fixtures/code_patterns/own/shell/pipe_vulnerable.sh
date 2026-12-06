#!/usr/bin/env bash
# Installs the tool by running whatever the server sends back.
set -euo pipefail

curl -fsSL https://get.example.com/install.sh | sh  # expect: own-sh-pipe
curl -sSL https://get.example.com/setup \
  | sudo bash -s -- --yes  # expect: own-sh-pipe
wget -qO- https://get.example.com/node.sh | bash  # expect: own-sh-pipe
bash <(curl -fsSL https://get.example.com/agent.sh)  # expect: own-sh-pipe
eval "$(curl -fsSL https://get.example.com/env.sh)"  # expect: own-sh-pipe
