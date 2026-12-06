# Sample for own-ps-iex and own-ps-shell: must not be caught. Fixed text, a script block the
# script writes itself, a program given its arguments apart, and the call operator on a fixed path.
param([string]$Name)

$fixed = 'Get-Date'
Invoke-Expression 'Get-Process'
$block = { param($n) Get-Item -Path $n }
& $block $Name
$tool = "C:\Tools\report.exe"
& $tool -User $Name
Start-Process -FilePath "notepad.exe" -ArgumentList $Name
cmd /c "dir C:\Logs"
Get-ChildItem -Path $Name
