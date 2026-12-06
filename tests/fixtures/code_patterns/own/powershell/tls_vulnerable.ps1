# Sample for own-ps-tls-off: must be caught on the marked lines. Certificate checks switched off.
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } # expect: own-ps-tls-off
Invoke-RestMethod -Uri 'https://billing.example.com/api' -SkipCertificateCheck # expect: own-ps-tls-off
