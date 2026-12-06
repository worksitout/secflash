# Sample for own-ps-iex and own-ps-shell (an Azure Function and a script with parameters): must
# be caught on the marked lines. Request data and the script's own arguments run as code.
using namespace System.Net

param($Request, $TriggerMetadata)

$expr = $Request.Query.Expression
$result = Invoke-Expression $expr # expect: own-ps-iex
$target = $Request.Body.Host
$ping = cmd /c "ping -n 1 $target" # expect: own-ps-shell

Push-OutputBinding -Name Response -Value ([HttpResponseContext]@{
    StatusCode = [HttpStatusCode]::OK
    Body = "$result $ping"
})

function Invoke-Task {
    param([string]$Command)
    iex "Get-Task $Command" # expect: own-ps-iex
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c run.bat $Command" # expect: own-ps-shell
}
