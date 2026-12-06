# Sample for own-ps-password and own-ps-secret: must not be caught. Values read when the script
# runs, a stand-in, and names that only point at a secret.
$secure = ConvertTo-SecureString $env:ADMIN_PASSWORD -AsPlainText -Force
$typed = Read-Host -AsSecureString -Prompt 'Password'
$apiToken = $env:API_TOKEN
$tokenFile = 'C:\secrets\token.txt'
$password = '<your-password>'
Publish-Module -Name Shop.Tools -NuGetApiKey $env:NUGET_KEY
$service = ConvertTo-SecureString "<your password here>" -AsPlainText -Force
$privateKey = "Deleted"
$lines = @(
    "#!/bin/sh",
    "cmd.exe /C ""$target"" $argList"
) -join "`n" | Set-Content $shimPath
