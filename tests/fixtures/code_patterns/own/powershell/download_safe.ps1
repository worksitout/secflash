# Sample for own-ps-download-run: must not be caught. The script is saved, its hash checked, and
# only then run; a JSON answer read as data.
$file = Join-Path $env:TEMP 'install.ps1'
Invoke-WebRequest https://get.example.com/install.ps1 -OutFile $file
$hash = (Get-FileHash $file -Algorithm SHA256).Hash
if ($hash -ne 'C0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00') { throw 'bad download' }
& $file
$release = Invoke-RestMethod https://api.example.com/release | ConvertTo-Json
# iex (iwr https://get.example.com/install.ps1) is how the old guide did it
