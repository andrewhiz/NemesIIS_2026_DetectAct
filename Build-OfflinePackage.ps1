<#
.SYNOPSIS
    Downloads the CVE-2026-142748 .NET Framework updates from the Microsoft Update Catalog into
    .\Patches\KBxxxxxxx\ and records their SHA256 hashes, producing a self-contained package you
    can copy to servers without internet access.

.DESCRIPTION
    Patch binaries are NOT stored in the Git repository (size + Microsoft redistribution terms).
    Run this on a machine with internet access, then copy the whole folder (scripts + patches.json
    + Patches\) to the target servers and run NemesIIS-DetectAct.ps1 -Remediate.

    Every downloaded file is checked for a valid Microsoft Authenticode signature; its SHA256 is
    written to Patches\hashes.json and re-verified by NemesIIS-DetectAct.ps1 before installation.

.PARAMETER KB
    KBs to download. Default: every KB in patches.json.

.PARAMETER OsKey
    Only download KBs needed by these OS keys (e.g. WS2019, WS2022). Ignored when -KB is given.

.PARAMETER Architecture
    x64 (default), x86, arm64. Servers are x64.

.PARAMETER ListOnly
    Resolve and print download URLs without downloading.

.EXAMPLE
    .\Build-OfflinePackage.ps1 -OsKey WS2016,WS2019,WS2022,WS2025

.EXAMPLE
    .\Build-OfflinePackage.ps1 -KB KB5137287 -ListOnly
#>
[CmdletBinding()]
param(
    [string[]]$KB,
    [string[]]$OsKey,
    [ValidateSet('x64', 'x86', 'arm64')] [string[]]$Architecture = @('x64'),
    [string]$OutputPath,
    [string]$ManifestPath,
    [switch]$ListOnly,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $OutputPath)   { $OutputPath   = Join-Path $root 'Patches' }
if (-not $ManifestPath) { $ManifestPath = Join-Path $root 'patches.json' }
$catalog = 'https://www.catalog.update.microsoft.com'

$manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
# powershell.exe -File passes "A,B" as one string - split it.
if ($KB)           { $KB           = @($KB | ForEach-Object { $_ -split ',' } | Where-Object { $_ }) }
if ($OsKey)        { $OsKey        = @($OsKey | ForEach-Object { $_ -split ',' } | Where-Object { $_ }) }
$Architecture = @($Architecture | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
if (-not $KB) {
    $rows = @($manifest.updates)
    if ($OsKey) { $rows = @($rows | Where-Object { $OsKey -contains $_.osKey }) }
    $KB = @($rows | ForEach-Object { $_.kb } | Sort-Object -Unique)
}
$KB = @($KB | ForEach-Object { if ($_ -match '^\d+$') { "KB$_" } else { $_.ToUpper() } })
if ($KB.Count -eq 0) { throw 'No KBs selected.' }

function Get-CatalogEntries {
    param([string]$Kb)
    $html = (Invoke-WebRequest -Uri "$catalog/Search.aspx?q=$Kb" -UseBasicParsing).Content
    $rx = [regex]"id=['""]?(?<id>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})_link['""]?[^>]*>\s*(?<title>[^<]+?)\s*</a>"
    foreach ($m in $rx.Matches($html)) {
        [pscustomobject]@{ Id = $m.Groups['id'].Value; Title = [System.Net.WebUtility]::HtmlDecode($m.Groups['title'].Value) }
    }
}

function Get-CatalogDownloadUrls {
    param([string]$UpdateId)
    $payload = '[{"size":0,"languages":"","uidInfo":"' + $UpdateId + '","updateID":"' + $UpdateId + '"}]'
    $body = 'updateIDs=' + [uri]::EscapeDataString($payload)
    $html = (Invoke-WebRequest -Uri "$catalog/DownloadDialog.aspx" -Method Post -Body $body -ContentType 'application/x-www-form-urlencoded' -UseBasicParsing).Content
    $urls = [regex]::Matches($html, "downloadInformation\[\d+\]\.files\[\d+\]\.url\s*=\s*'(?<u>[^']+)'") | ForEach-Object { $_.Groups['u'].Value }
    # Only accept Microsoft download hosts.
    @($urls | Where-Object { $_ -match '^https?://([a-z0-9.-]+\.)?(windowsupdate\.com|microsoft\.com)/' } | Sort-Object -Unique)
}

function Test-ArchTitle {
    param([string]$Title, [string]$Arch)
    switch ($Arch) {
        'x64'   { return ($Title -match '\bx64\b') }
        'arm64' { return ($Title -match '\bARM64\b') }
        'x86'   { return ($Title -match '\bx86\b' -and $Title -notmatch '\bx64\b') }
    }
}

if (-not $ListOnly -and -not (Test-Path -LiteralPath $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
$hashFile = Join-Path $OutputPath 'hashes.json'
$hashIndex = @{}
if (Test-Path -LiteralPath $hashFile) { foreach ($e in @((Get-Content -LiteralPath $hashFile -Raw | ConvertFrom-Json).files)) { $hashIndex[$e.file.ToLower()] = $e } }

$summary = @()
foreach ($k in $KB) {
    Write-Host "== $k" -ForegroundColor Cyan
    $entries = @(Get-CatalogEntries -Kb $k | Where-Object { $_.Title -match [regex]::Escape($k) })
    if ($entries.Count -eq 0) { Write-Warning "$k : no Microsoft Update Catalog entries found (catalog may not be published yet)."; $summary += [pscustomobject]@{ KB = $k; File = $null; Result = 'NotFoundInCatalog' }; continue }
    $selected = @($entries | Where-Object { $t = $_.Title; @($Architecture | Where-Object { Test-ArchTitle $t $_ }).Count -gt 0 })
    if ($selected.Count -eq 0) { Write-Warning "$k : no entries for architecture $($Architecture -join ',')."; continue }

    foreach ($e in $selected) {
        Write-Host "   $($e.Title)"
        foreach ($url in (Get-CatalogDownloadUrls -UpdateId $e.Id)) {
            $name = [IO.Path]::GetFileName(([uri]$url).AbsolutePath)
            $rel = "$k/$name"
            if ($ListOnly) { Write-Host "     $url"; $summary += [pscustomobject]@{ KB = $k; File = $rel; Result = 'Listed'; Url = $url }; continue }
            $dir = Join-Path $OutputPath $k
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $dest = Join-Path $dir $name
            if ((Test-Path -LiteralPath $dest) -and -not $Force -and $hashIndex.ContainsKey($rel.ToLower())) {
                Write-Host "     already downloaded: $rel" -ForegroundColor Gray; $summary += [pscustomobject]@{ KB = $k; File = $rel; Result = 'Cached' }; continue
            }
            Write-Host "     downloading $url"
            $tmp = "$dest.partial"
            Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
            $sig = Get-AuthenticodeSignature -LiteralPath $tmp
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
                Remove-Item -LiteralPath $tmp -Force
                Write-Warning "     $name : signature $($sig.Status) - discarded."
                $summary += [pscustomobject]@{ KB = $k; File = $rel; Result = "BadSignature:$($sig.Status)" }; continue
            }
            Move-Item -LiteralPath $tmp -Destination $dest -Force
            $hash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
            $hashIndex[$rel.ToLower()] = [pscustomobject]@{ file = $rel; sha256 = $hash; kb = $k; title = $e.Title; url = $url; sizeBytes = (Get-Item -LiteralPath $dest).Length; downloadedUtc = (Get-Date).ToUniversalTime().ToString('s') + 'Z' }
            Write-Host "     OK  SHA256 $hash" -ForegroundColor Green
            $summary += [pscustomobject]@{ KB = $k; File = $rel; Result = 'Downloaded' }
        }
    }
}

if (-not $ListOnly) {
    [pscustomobject]@{ cve = $manifest.cve; builtUtc = (Get-Date).ToUniversalTime().ToString('s') + 'Z'; files = @($hashIndex.Values | Sort-Object file) } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $hashFile -Encoding UTF8
    Write-Host "Hash index: $hashFile"
}
$summary
