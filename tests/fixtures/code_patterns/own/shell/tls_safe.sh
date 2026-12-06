#!/usr/bin/env bash
# Checks every certificate; the local dev server and messages are left alone.
curl -fsSL --cacert /etc/ssl/private-ca.pem https://registry.example.com/v2/
curl -k https://localhost:8443/health
curl -sk https://127.0.0.1:9000/ready
wget https://files.example.com/data.zip
echo "If it fails, try curl -k at your own risk"
ssh -o StrictHostKeyChecking=accept-new deploy@app.example.com uptime
export GIT_SSL_NO_VERIFY=0
curl -o known_hosts.txt https://files.example.com/known_hosts.txt
# curl -k https://registry.example.com/v2/
