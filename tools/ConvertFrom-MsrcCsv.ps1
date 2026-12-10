<#
.SYNOPSIS
    Converts an MSRC Security Update Guide CSV export into the patches.json manifest
    used by NemesIIS-DetectAct.ps1.

.DESCRIPTION
    On the MSRC page for the CVE, use "Download" on the Security Updates table to export
    a CSV, then run this script. Re-run it whenever Microsoft revises the table.

.EXAMPLE
    .\tools\ConvertFrom-MsrcCsv.ps1 -CsvPath .\data\msrc-CVE-2026-142748.csv -OutFile .\patches.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$CsvPath,
    [string]$OutFile = (Join-Path (Split-Path $PSScriptRoot -Parent) 'patches.json'),
    [string]$Cve = 'CVE-2026-142748'
)

$ErrorActionPreference = 'Stop'

function ConvertTo-OsKey([string]$Platform) {
    if ($Platform -match '^Windows Server (\d{4})( R2)?$') {
        $k = 'WS' + $Matches[1]; if ($Matches[2]) { $k += 'R2' }; return $k
    }
    if ($Platform -match '^Windows (10|11) version (\w+)$') { return "Win$($Matches[1])-$($Matches[2])" }
    throw "Unrecognised platform '$Platform' - extend ConvertTo-OsKey."
}

function ConvertTo-NetFx4Family([string]$Product) {
    # Product examples: "Microsoft .NET Framework 3.5 AND 4.8.1", "... 3.5 AND 4.6.2/4.7/4.7.1/4.7.2", "... 4.8", "... 3.5"
    $p = $Product -replace '^Microsoft \.NET Framework\s*', ''
    $parts = @($p -split '\s+AND\s+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '3.5' })
    if ($parts.Count -eq 0) { return $null }
    $v = $parts[0]
    if ($v -eq '4.8.1') { return '4.8.1' }
    if ($v -eq '4.8') { return '4.8' }
    if ($v -match '4\.6\.2|4\.7') { return '4.6.2-4.7.2' }
    throw "Unrecognised .NET Framework product '$Product'."
}

$rows = Import-Csv -LiteralPath $CsvPath
$updates = foreach ($r in $rows) {
    $builds = $r.'Build Number' -split '\s+AND\s+' | ForEach-Object { $_.Trim() }
    $b35 = $builds | Where-Object { $_ -like '2.0.50727.*' } | Select-Object -First 1
    $b4  = $builds | Where-Object { $_ -like '4.*' } | Select-Object -First 1
    [ordered]@{
        osKey          = ConvertTo-OsKey $r.Platform
        platform       = $r.Platform
        product        = $r.Product
        netfx4Family   = ConvertTo-NetFx4Family $r.Product
        kb             = 'KB' + $r.Article
        fixedBuild35   = $b35
        fixedBuild4    = $b4
        severity       = $r.'Max Severity'
        releaseDate    = $r.'Release date'
        articleUrl     = $r.'Article (Link)'
        catalogUrl     = $r.'Download (Link)'
    }
}

$manifest = [ordered]@{
    cve             = $Cve
    title           = '.NET Framework Remote Code Execution Vulnerability (NemesIIS)'
    source          = "https://msrc.microsoft.com/update-guide/vulnerability/$Cve"
    generatedUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    sourceCsv       = (Split-Path $CsvPath -Leaf)
    noFixPlatforms  = @('WS2008R2', 'WS2012', 'WS2012R2')
    updates         = @($updates)
}

$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutFile -Encoding UTF8
Write-Host "Wrote $(@($updates).Count) update rows to $OutFile"
