# Regenerates src/arpscan/oui.txt (MAC prefix -> vendor) from the IEEE registry.
$ErrorActionPreference = 'Stop'

$out = Join-Path $PSScriptRoot '..\src\arpscan\oui.txt'
$csv = Join-Path ([IO.Path]::GetTempPath()) 'oui.csv'

# curl.exe, because the IEEE site rejects PowerShell's web client
curl.exe -sSfL -o $csv 'https://standards-oui.ieee.org/oui/oui.csv'
if ($LASTEXITCODE -ne 0) { throw 'Download failed' }

$lines = Import-Csv $csv -Encoding UTF8 |
    Where-Object { $_.Assignment -match '^[0-9A-F]{6}$' } |
    Sort-Object Assignment -Unique |
    ForEach-Object { "$($_.Assignment)`t$($_.'Organization Name'.Trim())" }

[IO.File]::WriteAllLines($out, $lines, (New-Object Text.UTF8Encoding $false))

Write-Host "$($lines.Count) prefixes written to $out"
