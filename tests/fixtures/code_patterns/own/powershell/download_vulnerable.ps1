# Sample for own-ps-download-run: must be caught on the marked lines. Scripts fetched and run as
# they come.
iex (iwr https://get.example.com/install.ps1 -UseBasicParsing) # expect: own-ps-download-run
Invoke-RestMethod https://tools.example.com/setup.ps1 | Invoke-Expression # expect: own-ps-download-run
IEX ((New-Object Net.WebClient).DownloadString('https://x.example.com/a.ps1')) # expect: own-ps-download-run
& ([scriptblock]::Create((irm https://y.example.com/b.ps1))) # expect: own-ps-download-run
