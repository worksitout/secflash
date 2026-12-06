# Sample for own-ps-tls-off: must not be caught. The local development server, and checks on.
Invoke-RestMethod -Uri 'https://localhost:5001/health' -SkipCertificateCheck
Invoke-RestMethod -Uri 'https://billing.example.com/api' -SkipCertificateCheck:$false
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
