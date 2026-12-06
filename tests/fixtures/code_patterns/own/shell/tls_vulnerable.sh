#!/usr/bin/env bash
# Deploy helper that switches off every check on the way.
curl -k https://registry.example.com/v2/  # expect: own-sh-tls
curl -fsSLk -o app.tgz https://files.example.com/app.tgz  # expect: own-sh-tls
curl --insecure -X POST https://hooks.example.com/deploy  # expect: own-sh-tls
wget --no-check-certificate https://files.example.com/data.zip  # expect: own-sh-tls
export GIT_SSL_NO_VERIFY=1  # expect: own-sh-tls
git -c http.sslVerify=false clone https://git.example.com/shop.git  # expect: own-sh-tls
export NODE_TLS_REJECT_UNAUTHORIZED=0  # expect: own-sh-tls
ssh -o StrictHostKeyChecking=no deploy@app.example.com uptime  # expect: own-sh-tls
npm config set strict-ssl false  # expect: own-sh-tls
pip install --trusted-host pypi.example.com shoplib  # expect: own-sh-tls
