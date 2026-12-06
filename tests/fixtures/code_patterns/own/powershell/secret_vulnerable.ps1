# Sample for own-ps-password and own-ps-secret: must be caught on the marked lines. A password
# given as plain text, a token in a variable and a key handed to a command.
$secure = ConvertTo-SecureString 'Spr1ng-Admin-2026' -AsPlainText -Force # expect: own-ps-password
$credential = New-Object System.Management.Automation.PSCredential ('admin', $secure)
$apiToken = 'f4c2d9e81b7a4c03' # expect: own-ps-secret
Publish-Module -Name Shop.Tools -NuGetApiKey 'oy2kd3m4n5p6q7r8s9t0' -ApiKey 'oy2kd3m4n5p6q7r8s9t0' # expect: own-ps-secret
$service = New-Object PSCredential -ArgumentList 'svc-backup', (convertto-securestring "blue harbour lamp" -asplaintext -force) # expect: own-ps-password
