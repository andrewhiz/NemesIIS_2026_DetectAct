<#
.SYNOPSIS
    Detects (and optionally remediates) CVE-2026-142748 "NemesIIS" - .NET Framework / ASP.NET
    runtime-compilation Remote Code Execution - on the local Windows machine.

.DESCRIPTION
    Detection (default, read-only):
      * Identifies the Windows version and maps it to the MSRC Security Updates table.
      * Detects .NET Framework 4.x (release key -> 4.6.2-4.7.2 / 4.8 / 4.8.1) and .NET Framework 3.5.
      * Detects IIS, the ASP.NET IIS features and managed application pools (exposure).
      * Decides "patched" if EITHER the required KB is installed OR System.Web.dll is at/above the
        fixed build listed by MSRC (later cumulative updates supersede the December 2026 KB).
      * Detects a pending reboot (patch installed but old System.Web.dll still loaded).

    Remediation (-Remediate):
      * Installs the matching .msu from the offline package folder (.\Patches\KBxxxxxxx\),
        after verifying the SHA256 recorded by Build-OfflinePackage.ps1 and the Microsoft
        Authenticode signature.
      * Optionally downloads missing packages from the Microsoft Update Catalog (-DownloadMissing).
      * Optionally restarts the machine (-Restart). A restart is required to complete the fix.

    Hunting (-HuntIOC, read-only):
      * Looks for published NemesIIS indicators of compromise: dropped files, Defender exclusions,
        suspicious scheduled tasks, w3wp.exe -> vbc.exe/cmd.exe process events, IIS/HTTPERR log
        patterns and recently changed .aspx/.ashx files in web roots. Heuristic - review hits manually.

    Exit codes:
      0 = PATCHED or NOT_AFFECTED
      1 = VULNERABLE (unpatched)
      2 = NO_FIX_AVAILABLE (unsupported OS / .NET version - upgrade or isolate)
      3 = ERROR
      4 = PATCHED_PENDING_RESTART

.PARAMETER Remediate
    Install missing updates. Without it the script changes nothing.

.PARAMETER PatchPath
    Folder containing KBxxxxxxx sub-folders with .msu files. Default: .\Patches next to this script.

.PARAMETER DownloadMissing
    With -Remediate: download packages not found in PatchPath from the Microsoft Update Catalog.

.PARAMETER Restart
    With -Remediate: restart the computer automatically if the install requires it.

.PARAMETER HuntIOC
    Also run the read-only indicator-of-compromise checks.

.PARAMETER OutputPath
    Where JSON/CSV/log results are written. Default: $env:ProgramData\NemesIIS.

.EXAMPLE
    .\NemesIIS-DetectAct.ps1
    Detect only.

.EXAMPLE
    .\NemesIIS-DetectAct.ps1 -Remediate -WhatIf
    Show which package would be installed.

.EXAMPLE
    .\NemesIIS-DetectAct.ps1 -Remediate -HuntIOC -Restart
    Patch from the offline package, hunt for IOCs and reboot if required.

.LINK
    https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Remediate,
    [string]$PatchPath,
    [switch]$DownloadMissing,
    [switch]$Restart,
    [switch]$HuntIOC,
    [int]$HuntDays = 14,
    [string]$ManifestPath,
    [string]$OutputPath = (Join-Path $env:ProgramData 'NemesIIS'),
    [switch]$SkipSignatureCheck,
    [double]$MinFreeSpaceGB = 3,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$script:Version = '1.0.0'
$script:Cve = 'CVE-2026-142748'
$script:ScriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $PatchPath)    { $PatchPath    = Join-Path $script:ScriptRoot 'Patches' }
if (-not $ManifestPath) { $ManifestPath = Join-Path $script:ScriptRoot 'patches.json' }
$script:LogLines = New-Object System.Collections.Generic.List[string]

#region ---------- helpers ----------
function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'ACTION')] [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $script:LogLines.Add($line)
    if ($Quiet) { return }
    $color = @{ INFO = 'Gray'; OK = 'Green'; WARN = 'Yellow'; ERROR = 'Red'; ACTION = 'Cyan' }[$Level]
    Write-Host $line -ForegroundColor $color
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function ConvertTo-VersionOrNull {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [version]) { return $Value }
    $m = [regex]::Match([string]$Value, '\d+(\.\d+){1,3}')
    if ($m.Success) { return [version]$m.Value }
    return $null
}

function Get-FileVersionOrNull {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    return New-Object Version $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
}
#endregion

#region ---------- pure decision logic (unit tested) ----------
function Get-OsKey {
    <# Maps Windows build/edition to the osKey used in patches.json. #>
    param([string]$InstallationType, [int]$Build, [string]$DisplayVersion)
    if ($InstallationType -like 'Server*') {
        switch ($Build) {
            7601  { return 'WS2008R2' }
            9200  { return 'WS2012' }
            9600  { return 'WS2012R2' }
            14393 { return 'WS2016' }
            17763 { return 'WS2019' }
            20348 { return 'WS2022' }
            26100 { return 'WS2025' }
            default { return "WS-build$Build" }
        }
    }
    if ($Build -ge 22000) {
        if ($DisplayVersion) { return "Win11-$DisplayVersion" }
        return "Win11-build$Build"
    }
    switch ($Build) {
        14393 { return 'Win10-1607' }
        17763 { return 'Win10-1809' }
        19044 { return 'Win10-21H2' }
        19045 { return 'Win10-22H2' }
        default { return "Win10-build$Build" }
    }
}

function Get-NetFx4Family {
    <# Maps the NDP\v4\Full Release DWORD to a servicing family. #>
    param([int]$Release)
    if ($Release -ge 533320) { return '4.8.1' }
    if ($Release -ge 528040) { return '4.8' }
    if ($Release -ge 394802) { return '4.6.2-4.7.2' }
    if ($Release -gt 0)      { return 'pre-4.6.2' }
    return $null
}

function Get-NetFx4VersionName {
    param([int]$Release)
    $map = @(@(533320, '4.8.1'), @(528040, '4.8'), @(461808, '4.7.2'), @(461308, '4.7.1'), @(460798, '4.7'), @(394802, '4.6.2'),
        @(394254, '4.6.1'), @(393295, '4.6'), @(379893, '4.5.2'), @(378675, '4.5.1'), @(378389, '4.5'))
    foreach ($pair in $map) { if ($Release -ge $pair[0]) { return $pair[1] } }
    return $null
}

function Resolve-Requirements {
    <#
      Returns one requirement object per vulnerable component (NetFx4 / NetFx35) with the KB that fixes it
      and whether it is already satisfied.
    #>
    param(
        [Parameter(Mandatory)] [string]$OsKey,
        [string]$NetFx4Family,
        [bool]$Has35,
        [version]$SystemWeb4Version,
        [version]$SystemWeb2Version,
        [string[]]$InstalledKBs = @(),
        [bool]$RebootPending,
        [Parameter(Mandatory)] $Manifest
    )
    $rows = @($Manifest.updates | Where-Object { $_.osKey -eq $OsKey })
    $reqs = New-Object System.Collections.Generic.List[object]

    $new = {
        param($Component, $Row, $Current, $Note)
        $fixed = $null; $kb = $null
        if ($Row) {
            $kb = $Row.kb
            $fixed = if ($Component -eq 'NetFx4') { ConvertTo-VersionOrNull $Row.fixedBuild4 } else { ConvertTo-VersionOrNull $Row.fixedBuild35 }
        }
        $kbInstalled = [bool]($kb -and ($InstalledKBs -contains $kb))
        $filePatched = [bool]($fixed -and $Current -and ($Current -ge $fixed))
        $status =
            if (-not $Row) { 'NO_FIX_AVAILABLE' }
            elseif ($filePatched) { 'PATCHED' }
            elseif ($kbInstalled -and $RebootPending) { 'PATCHED_PENDING_RESTART' }
            elseif ($kbInstalled) { 'PATCHED' }
            else { 'VULNERABLE' }
        [pscustomobject]@{
            Component      = $Component
            KB             = $kb
            FixedVersion   = if ($fixed) { $fixed.ToString() } else { $null }
            CurrentVersion = if ($Current) { $Current.ToString() } else { $null }
            KBInstalled    = $kbInstalled
            FilePatched    = $filePatched
            Status         = $status
            Note           = $Note
        }
    }

    $row4 = $null
    if ($NetFx4Family) {
        if ($NetFx4Family -eq 'pre-4.6.2') {
            $reqs.Add((& $new 'NetFx4' $null $SystemWeb4Version '.NET Framework 4.x below 4.6.2 is out of support and has no fix: upgrade to 4.8/4.8.1, then patch.'))
        }
        else {
            $row4 = $rows | Where-Object { $_.netfx4Family -eq $NetFx4Family } | Select-Object -First 1
            $note = if ($row4) { $row4.product } elseif ($rows.Count -eq 0) { "No update published for $OsKey." } else { "No update published for .NET $NetFx4Family on $OsKey." }
            $reqs.Add((& $new 'NetFx4' $row4 $SystemWeb4Version $note))
        }
    }

    if ($Has35) {
        # Prefer the same combined KB that fixes 4.x; otherwise the row that covers 3.5 on this OS.
        $row35 = if ($row4 -and $row4.fixedBuild35) { $row4 } else { $rows | Where-Object { $_.fixedBuild35 } | Select-Object -First 1 }
        $note = if ($row35) { $row35.product } elseif ($rows.Count -eq 0) { "No update published for $OsKey." } else { "No .NET 3.5 update published for $OsKey." }
        $reqs.Add((& $new 'NetFx35' $row35 $SystemWeb2Version $note))
    }
    return $reqs.ToArray()
}

function Get-OverallStatus {
    param([object[]]$Requirements)
    if (-not $Requirements -or $Requirements.Count -eq 0) { return 'NOT_AFFECTED' }
    $s = @($Requirements | ForEach-Object { $_.Status })
    if ($s -contains 'VULNERABLE')              { return 'VULNERABLE' }
    if ($s -contains 'NO_FIX_AVAILABLE')        { return 'NO_FIX_AVAILABLE' }
    if ($s -contains 'PATCHED_PENDING_RESTART') { return 'PATCHED_PENDING_RESTART' }
    return 'PATCHED'
}

function Get-ExitCode {
    param([string]$Status)
    switch ($Status) {
        'PATCHED'                 { 0 }
        'NOT_AFFECTED'            { 0 }
        'VULNERABLE'              { 1 }
        'NO_FIX_AVAILABLE'        { 2 }
        'PATCHED_PENDING_RESTART' { 4 }
        default                   { 3 }
    }
}
#endregion

#region ---------- system inventory ----------
function Get-OSInfo {
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int](Get-RegValue $cv 'CurrentBuildNumber')
    $info = [pscustomobject]@{
        ProductName      = Get-RegValue $cv 'ProductName'
        InstallationType = Get-RegValue $cv 'InstallationType'
        DisplayVersion   = Get-RegValue $cv 'DisplayVersion'
        ReleaseId        = Get-RegValue $cv 'ReleaseId'
        Build            = $build
        UBR              = Get-RegValue $cv 'UBR'
        Architecture     = $env:PROCESSOR_ARCHITECTURE
        OsKey            = $null
    }
    if ($build -ge 22000 -and $info.ProductName -like 'Windows 10*') { $info.ProductName = $info.ProductName -replace 'Windows 10', 'Windows 11' }
    $dv = if ($info.DisplayVersion) { $info.DisplayVersion } else { $info.ReleaseId }
    $info.OsKey = Get-OsKey -InstallationType $info.InstallationType -Build $build -DisplayVersion $dv
    return $info
}

function Get-NetFxInfo {
    $ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
    $release = [int](Get-RegValue "$ndp\v4\Full" 'Release')
    $fw = Join-Path $env:WINDIR 'Microsoft.NET'
    $sw4 = @((Get-FileVersionOrNull "$fw\Framework64\v4.0.30319\System.Web.dll"), (Get-FileVersionOrNull "$fw\Framework\v4.0.30319\System.Web.dll")) | Where-Object { $_ }
    $sw2 = @((Get-FileVersionOrNull "$fw\Framework64\v2.0.50727\System.Web.dll"), (Get-FileVersionOrNull "$fw\Framework\v2.0.50727\System.Web.dll")) | Where-Object { $_ }
    $has35 = ((Get-RegValue "$ndp\v3.5" 'Install') -eq 1) -and (@($sw2).Count -gt 0)
    [pscustomobject]@{
        NetFx4Release     = $release
        NetFx4Version     = Get-NetFx4VersionName $release
        NetFx4Family      = Get-NetFx4Family $release
        Has35             = [bool]$has35
        # Use the LOWEST copy (32/64-bit) - every copy must be fixed.
        SystemWeb4Version = ($sw4 | Sort-Object | Select-Object -First 1)
        SystemWeb2Version = ($sw2 | Sort-Object | Select-Object -First 1)
    }
}

function Get-IISInfo {
    $inetstp = 'HKLM:\SOFTWARE\Microsoft\InetStp'
    $major = Get-RegValue $inetstp 'MajorVersion'
    $svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    $comp = "$inetstp\Components"
    $info = [pscustomobject]@{
        Installed        = [bool]($major -or $svc)
        Version          = if ($major) { '{0}.{1}' -f $major, (Get-RegValue $inetstp 'MinorVersion') } else { $null }
        W3SVCStatus      = if ($svc) { [string]$svc.Status } else { 'NotInstalled' }
        AspNet45Feature  = ((Get-RegValue $comp 'ASPNET45') -eq 1)
        AspNet35Feature  = ((Get-RegValue $comp 'ASPNET') -eq 1)
        ManagedAppPools  = @()
        SiteCount        = 0
        PhysicalPaths    = @()
        LogDirectory     = $null
        Exposed          = $false
    }
    $cfgPath = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $cfgPath) {
        try {
            [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw -ErrorAction Stop
            $ah = $cfg.configuration.'system.applicationHost'
            $defaults = $ah.applicationPools.applicationPoolDefaults
            $defRuntime = if ($defaults -and $defaults.GetAttribute('managedRuntimeVersion')) { $defaults.GetAttribute('managedRuntimeVersion') } else { 'v4.0' }
            $pools = foreach ($p in @($ah.applicationPools.add)) {
                if (-not $p) { continue }
                $rt = if ($p.HasAttribute('managedRuntimeVersion')) { $p.GetAttribute('managedRuntimeVersion') } else { $defRuntime }
                if ($rt) {
                    [pscustomobject]@{ Name = $p.name; Runtime = $rt; Pipeline = $(if ($p.HasAttribute('managedPipelineMode')) { $p.managedPipelineMode } else { 'Integrated' }) }
                }
            }
            $info.ManagedAppPools = @($pools)
            $sites = @($ah.sites.site)
            $info.SiteCount = @($sites | Where-Object { $_ }).Count
            $info.PhysicalPaths = @($sites | ForEach-Object { $_.application } | ForEach-Object { $_.virtualDirectory } |
                ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) } | Where-Object { $_ } | Sort-Object -Unique)
            $logDir = $ah.sites.siteDefaults.logFile.directory
            if (-not $logDir) { $logDir = '%SystemDrive%\inetpub\logs\LogFiles' }
            $info.LogDirectory = [Environment]::ExpandEnvironmentVariables($logDir)
        }
        catch { Write-Log "Could not parse applicationHost.config: $($_.Exception.Message)" 'WARN' }
    }
    $info.Exposed = $info.Installed -and ($info.AspNet45Feature -or $info.AspNet35Feature -or (@($info.ManagedAppPools).Count -gt 0))
    return $info
}

function Get-InstalledKBs {
    $kbs = New-Object System.Collections.Generic.HashSet[string]
    try { Get-HotFix -ErrorAction Stop | ForEach-Object { if ($_.HotFixID) { [void]$kbs.Add($_.HotFixID.ToUpper()) } } } catch { Write-Log "Get-HotFix failed: $($_.Exception.Message)" 'WARN' }
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    try {
        Get-ChildItem -LiteralPath $cbs -ErrorAction Stop | Where-Object { $_.PSChildName -match 'KB\d{6,8}' } | ForEach-Object {
            $kb = [regex]::Match($_.PSChildName, 'KB\d{6,8}').Value.ToUpper()
            $state = $_.GetValue('CurrentState')
            if ($state -eq 112) { [void]$kbs.Add($kb) }   # 0x70 = Installed
        }
    }
    catch { Write-Log "CBS package enumeration failed (run as Administrator for full results)." 'WARN' }
    return , @($kbs)
}

function Get-SystemDriveFreeGB {
    try {
        $d = New-Object System.IO.DriveInfo ($env:SystemDrive.TrimEnd('\') + '\')
        return [math]::Round($d.AvailableFreeSpace / 1GB, 2)
    }
    catch { return $null }
}

function Test-RebootPending {
    $reasons = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'CBS' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'WindowsUpdate' }
    $pfro = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'
    if ($pfro -and (@($pfro) -match 'Microsoft\.NET').Count -gt 0) { $reasons += 'PendingFileRename(.NET)' }
    return , $reasons
}
#endregion

#region ---------- remediation ----------
function Get-ArchToken {
    switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'x64' } 'ARM64' { 'arm64' } 'x86' { 'x86' } default { 'x64' } }
}

function Get-PackageHashes {
    $file = Join-Path $PatchPath 'hashes.json'
    if (-not (Test-Path -LiteralPath $file)) { return @{} }
    $h = @{}
    foreach ($e in @((Get-Content -LiteralPath $file -Raw | ConvertFrom-Json).files)) { $h[$e.file.ToLower()] = $e.sha256.ToUpper() }
    return $h
}

function Find-PatchFiles {
    param([string]$KB)
    $dir = Join-Path $PatchPath $KB
    if (-not (Test-Path -LiteralPath $dir)) { return @() }
    $all = @(Get-ChildItem -LiteralPath $dir -Recurse -File -Include *.msu, *.cab)
    $arch = Get-ArchToken
    $match = @($all | Where-Object { $_.Name -match "[-_]$arch[-_.]" })
    if ($match.Count -gt 0) { return $match }
    # No arch token in names - only use files that don't name a *different* arch.
    return @($all | Where-Object { $_.Name -notmatch '[-_](x64|x86|arm64)[-_.]' })
}

function Test-PatchFile {
    param([System.IO.FileInfo]$File, [hashtable]$Hashes)
    $rel = $File.FullName.Substring($PatchPath.TrimEnd('\').Length + 1).Replace('\', '/').ToLower()
    if ($Hashes.ContainsKey($rel)) {
        $actual = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash.ToUpper()
        if ($actual -ne $Hashes[$rel]) { Write-Log "SHA256 mismatch for $rel - refusing to install." 'ERROR'; return $false }
        Write-Log "SHA256 verified: $rel" 'OK'
    }
    else { Write-Log "No recorded SHA256 for $rel (package not built by Build-OfflinePackage.ps1)." 'WARN' }

    if ($SkipSignatureCheck) { Write-Log 'Signature check skipped (-SkipSignatureCheck).' 'WARN'; return $true }
    $sig = Get-AuthenticodeSignature -LiteralPath $File.FullName
    if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation') {
        Write-Log "Authenticode OK ($($sig.SignerCertificate.Subject.Split(',')[0]))" 'OK'; return $true
    }
    Write-Log "Authenticode check failed for $($File.Name): $($sig.Status) $($sig.StatusMessage). Use -SkipSignatureCheck only if you obtained the file from Microsoft yourself." 'ERROR'
    return $false
}

function Install-PatchFile {
    <# Returns 'Installed', 'RebootRequired', 'AlreadyInstalled', 'NotApplicable' or 'Failed'. #>
    param([System.IO.FileInfo]$File)
    if (Get-Command Add-WindowsPackage -ErrorAction SilentlyContinue) {
        try {
            Write-Log "DISM: Add-WindowsPackage -Online -PackagePath '$($File.FullName)' -NoRestart" 'ACTION'
            $r = Add-WindowsPackage -Online -PackagePath $File.FullName -NoRestart -ErrorAction Stop -WarningAction SilentlyContinue
            if ($r.RestartNeeded) { return 'RebootRequired' } else { return 'Installed' }
        }
        catch {
            $msg = $_.Exception.Message; $hr = $_.Exception.HResult
            if ($msg -match '0x800f081e' -or $hr -eq -2146498530) { return 'NotApplicable' }
            if ($msg -match '0x800f0922|0x80070bc2' ) { return 'RebootRequired' }
            if ($msg -match '0x80070070' -or $hr -eq -2147024784) { Write-Log "Install failed: not enough disk space on $env:SystemDrive (0x80070070). Free up space and re-run." 'ERROR'; return 'Failed' }
            Write-Log "DISM failed ($msg) - falling back to wusa.exe" 'WARN'
        }
    }
    $wusa = Join-Path $env:WINDIR 'System32\wusa.exe'
    Write-Log "wusa.exe `"$($File.FullName)`" /quiet /norestart" 'ACTION'
    $p = Start-Process -FilePath $wusa -ArgumentList "`"$($File.FullName)`"", '/quiet', '/norestart' -Wait -PassThru
    switch ($p.ExitCode) {
        0          { 'Installed' }
        3010       { 'RebootRequired' }
        2359302    { 'AlreadyInstalled' }   # 0x240006 WU_S_ALREADY_INSTALLED
        -2145124329 { 'NotApplicable' }     # 0x80240017 WU_E_NOT_APPLICABLE
        -2147024784 { Write-Log "wusa: not enough disk space on $env:SystemDrive (0x80070070). Free up space and re-run." 'ERROR'; 'Failed' }
        default    { Write-Log "wusa exit code $($p.ExitCode)" 'ERROR'; 'Failed' }
    }
}

function Invoke-Remediation {
    param([object[]]$Requirements)
    $results = @()
    $kbs = @($Requirements | Where-Object { $_.Status -eq 'VULNERABLE' -and $_.KB } | ForEach-Object { $_.KB } | Sort-Object -Unique)
    if ($kbs.Count -eq 0) { Write-Log 'Nothing to install.' 'OK'; return $results }

    if ($DownloadMissing) {
        $missing = @($kbs | Where-Object { @(Find-PatchFiles $_).Count -eq 0 })
        if ($missing.Count -gt 0) {
            $builder = Join-Path $script:ScriptRoot 'Build-OfflinePackage.ps1'
            Write-Log "Downloading from Microsoft Update Catalog: $($missing -join ', ')" 'ACTION'
            & $builder -KB $missing -Architecture (Get-ArchToken) -OutputPath $PatchPath -ManifestPath $ManifestPath
        }
    }

    $hashes = Get-PackageHashes
    foreach ($kb in $kbs) {
        $files = @(Find-PatchFiles $kb)
        if ($files.Count -eq 0) {
            Write-Log "$kb : no package in $(Join-Path $PatchPath $kb). Run Build-OfflinePackage.ps1 or use -DownloadMissing." 'ERROR'
            $results += [pscustomobject]@{ KB = $kb; File = $null; Result = 'PackageMissing' }; continue
        }
        $done = $false
        foreach ($f in $files) {
            if (-not (Test-PatchFile -File $f -Hashes $hashes)) { $results += [pscustomobject]@{ KB = $kb; File = $f.Name; Result = 'VerificationFailed' }; continue }
            if (-not $PSCmdlet.ShouldProcess("$env:COMPUTERNAME", "Install $kb ($($f.Name))")) { $results += [pscustomobject]@{ KB = $kb; File = $f.Name; Result = 'WhatIf' }; $done = $true; break }
            $r = Install-PatchFile -File $f
            Write-Log "$kb / $($f.Name): $r" $(if ($r -in 'Installed', 'RebootRequired', 'AlreadyInstalled') { 'OK' } elseif ($r -eq 'NotApplicable') { 'INFO' } else { 'ERROR' })
            $results += [pscustomobject]@{ KB = $kb; File = $f.Name; Result = $r }
            if ($r -in 'Installed', 'RebootRequired', 'AlreadyInstalled') { $done = $true; break }
        }
        if (-not $done) { Write-Log "$kb : no applicable package was installed." 'ERROR' }
    }
    return $results
}
#endregion

#region ---------- IOC hunting ----------
function Invoke-IOCHunt {
    param($IIS, [int]$Days)
    $since = (Get-Date).AddDays(-$Days)
    $hits = New-Object System.Collections.Generic.List[object]
    $add = { param($Type, $Detail) $hits.Add([pscustomobject]@{ Type = $Type; Detail = $Detail }); Write-Log "IOC [$Type] $Detail" 'WARN' }

    # 1. Files reported dropped in NemesIIS intrusions (Huntress, Dec 2026)
    $paths = @("$env:WINDIR\Temp\svchost.exe", "$env:WINDIR\Temp\gp.exe", "$env:ProgramData\netsvc", "$env:WINDIR\Temp\nm-helper.exe", "$env:WINDIR\Temp\install.ps1", "$env:WINDIR\Temp\m15.dll")
    foreach ($p in $paths) { if (Test-Path -LiteralPath $p) { & $add 'File' $p } }
    Get-ChildItem -LiteralPath "$env:WINDIR\Temp" -Filter 'KB*.tmp' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^KB\d+\.tmp$' } | ForEach-Object { & $add 'File' $_.FullName }
    Get-ChildItem -LiteralPath "$env:WINDIR\Temp" -Filter 'o_*.txt' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^o_\w{6}\.txt$' } | ForEach-Object { & $add 'File' "$($_.FullName) (command output capture pattern)" }

    # 2. Defender exclusions
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        foreach ($e in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) { if ($e -and $e -match 'netsvc|\\Windows\\Temp|\\ProgramData\\?$') { & $add 'DefenderExclusion' $e } }
    }
    catch { Write-Log 'Defender preferences not readable (not installed or not admin).' 'INFO' }

    # 3. Scheduled tasks launching from Temp / netsvc
    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $t = $_
            foreach ($a in @($t.Actions)) {
                if (-not $a -or -not $a.PSObject.Properties['Execute']) { continue }   # COM-handler actions have no Execute
                $cmd = "$($a.Execute) $($a.Arguments)"
                if ($cmd -match '\\Windows\\Temp\\|\\ProgramData\\netsvc|nm-helper|gp\.exe') { & $add 'ScheduledTask' "$($t.TaskPath)$($t.TaskName): $cmd" }
            }
        }
    }
    catch { Write-Log "Scheduled task enumeration failed: $($_.Exception.Message)" 'INFO' }

    # 4. Process creation events: w3wp.exe spawning vbc.exe / cmd.exe / powershell.exe
    $procFilters = @(
        @{ LogName = 'Security'; Id = 4688; StartTime = $since },
        @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since }
    )
    foreach ($f in $procFilters) {
        try {
            Get-WinEvent -FilterHashtable $f -MaxEvents 50000 -ErrorAction Stop | Where-Object {
                $_.Message -match 'w3wp\.exe' -and $_.Message -match '\\(vbc|cmd|powershell|pwsh|whoami)\.exe'
            } | Select-Object -First 25 | ForEach-Object {
                $img = ([regex]::Match($_.Message, '(?im)^\s*(New Process Name|Image):\s*(.+)$')).Groups[2].Value.Trim()
                & $add 'ProcessEvent' "$($_.TimeCreated.ToString('s')) $($f.LogName)/$($f.Id): w3wp.exe -> $img"
            }
        }
        catch { Write-Log "No usable events in $($f.LogName) ($($_.Exception.Message.Split([Environment]::NewLine)[0]))" 'INFO' }
    }

    # 5. IIS + HTTPERR log patterns (heuristic, from public research)
    $patterns = @('WinSxS', 'aspnet_webadmin', '/:"', '%2F:%22')
    $logDirs = @()
    if ($IIS.LogDirectory -and (Test-Path -LiteralPath $IIS.LogDirectory)) { $logDirs += $IIS.LogDirectory }
    $httpErr = Join-Path $env:WINDIR 'System32\LogFiles\HTTPERR'
    if (Test-Path -LiteralPath $httpErr) { $logDirs += $httpErr }
    foreach ($d in $logDirs) {
        $files = Get-ChildItem -LiteralPath $d -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since }
        foreach ($lf in $files) {
            $m = Select-String -LiteralPath $lf.FullName -Pattern $patterns -SimpleMatch -ErrorAction SilentlyContinue | Select-Object -First 3
            foreach ($x in $m) { & $add 'WebLog' ("{0}:{1}: {2}" -f $lf.FullName, $x.LineNumber, ($x.Line.Substring(0, [Math]::Min(300, $x.Line.Length)))) }
        }
    }

    # 6. Recently created/modified script files in web roots (possible webshells)
    foreach ($root in @($IIS.PhysicalPaths)) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Recurse -File -Include *.aspx, *.ashx, *.asmx, *.asp, *.cshtml, *.config -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $since -or $_.CreationTime -ge $since } | Select-Object -First 50 |
            ForEach-Object { & $add 'RecentWebFile' "$($_.FullName) (modified $($_.LastWriteTime.ToString('s')))" }
    }

    if ($hits.Count -eq 0) { Write-Log "IOC hunt: no indicators found in the last $Days days." 'OK' }
    else { Write-Log "IOC hunt: $($hits.Count) item(s) need manual review. If compromise is confirmed, patching alone is NOT enough: isolate, investigate, and rotate the machineKey and credentials." 'WARN' }
    return $hits.ToArray()
}
#endregion

#region ---------- main ----------
function Invoke-NemesIISCheck {
    $isAdmin = Test-IsAdmin
    Write-Log "NemesIIS-DetectAct v$script:Version - $script:Cve - $env:COMPUTERNAME"
    if (-not $isAdmin) { Write-Log 'Not running as Administrator: KB detection may be incomplete and -Remediate/-HuntIOC are limited.' 'WARN' }
    if (-not (Test-Path -LiteralPath $ManifestPath)) { throw "Manifest not found: $ManifestPath" }
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json

    $os = Get-OSInfo
    $fx = Get-NetFxInfo
    $iis = Get-IISInfo
    $kbs = Get-InstalledKBs
    $reboot = Test-RebootPending

    Write-Log ("OS: {0} ({1}) build {2}.{3} -> {4}" -f $os.ProductName, $os.InstallationType, $os.Build, $os.UBR, $os.OsKey)
    Write-Log (".NET Framework 4.x: {0} (release {1}, family {2}); System.Web.dll {3}" -f $fx.NetFx4Version, $fx.NetFx4Release, $fx.NetFx4Family, $fx.SystemWeb4Version)
    Write-Log (".NET Framework 3.5: {0}; System.Web.dll {1}" -f $(if ($fx.Has35) { 'installed' } else { 'not installed' }), $fx.SystemWeb2Version)
    Write-Log ("IIS: {0} (W3SVC {1}); ASP.NET 4.x feature: {2}; ASP.NET 3.5 feature: {3}; managed app pools: {4}; sites: {5}" -f $(if ($iis.Installed) { $iis.Version } else { 'not installed' }), $iis.W3SVCStatus, $iis.AspNet45Feature, $iis.AspNet35Feature, @($iis.ManagedAppPools).Count, $iis.SiteCount)
    if ($reboot.Count) { Write-Log "Reboot pending: $($reboot -join ', ')" 'WARN' }
    $freeGB = Get-SystemDriveFreeGB
    $lowDisk = ($null -ne $freeGB) -and ($freeGB -lt $MinFreeSpaceGB)
    if ($lowDisk) {
        Write-Log ("Low disk space: {0} has {1} GB free (< {2} GB). .NET updates can fail to install - free up space (e.g. Disk Cleanup, 'Dism /Online /Cleanup-Image /StartComponentCleanup') before patching." -f $env:SystemDrive, $freeGB, $MinFreeSpaceGB) 'WARN'
    }
    elseif ($null -ne $freeGB) { Write-Log ("System drive {0} free space: {1} GB" -f $env:SystemDrive, $freeGB) }

    $resolve = {
        param($fxInfo, $kbList, $rebootList)
        Resolve-Requirements -OsKey $os.OsKey -NetFx4Family $fxInfo.NetFx4Family -Has35 $fxInfo.Has35 `
            -SystemWeb4Version $fxInfo.SystemWeb4Version -SystemWeb2Version $fxInfo.SystemWeb2Version `
            -InstalledKBs $kbList -RebootPending ([bool]$rebootList.Count) -Manifest $manifest
    }
    $reqs = @(& $resolve $fx $kbs $reboot)
    foreach ($r in $reqs) {
        $lvl = switch ($r.Status) { 'PATCHED' { 'OK' } 'VULNERABLE' { 'ERROR' } default { 'WARN' } }
        Write-Log ("{0}: {1}  KB={2} fixed>={3} current={4} kbInstalled={5}  {6}" -f $r.Component, $r.Status, $r.KB, $r.FixedVersion, $r.CurrentVersion, $r.KBInstalled, $r.Note) $lvl
    }
    $status = Get-OverallStatus $reqs
    if ($manifest.noFixPlatforms -contains $os.OsKey -or ($status -eq 'NO_FIX_AVAILABLE')) {
        Write-Log "No Microsoft fix is published for this OS/.NET combination. Upgrade, or isolate the server (restrict access, WAF rule for $script:Cve, stop W3SVC if unused)." 'WARN'
    }

    $remediation = @()
    if ($Remediate -and $status -eq 'VULNERABLE') {
        if (-not $isAdmin) { throw '-Remediate requires an elevated (Administrator) session.' }
        if ($lowDisk) { Write-Log "Attempting install despite low disk space - if it fails with a disk/space error, free up space on $env:SystemDrive and re-run." 'WARN' }
        $remediation = @(Invoke-Remediation -Requirements $reqs)
        if (-not $WhatIfPreference) {
            $fx = Get-NetFxInfo; $kbs = Get-InstalledKBs; $reboot = Test-RebootPending
            # Servicing may not report a KB as installed until after the restart - trust the installer result.
            $justInstalled = @($remediation | Where-Object { $_.Result -in 'Installed', 'RebootRequired', 'AlreadyInstalled' } | ForEach-Object { $_.KB })
            $kbs = @($kbs) + $justInstalled | Sort-Object -Unique
            if ($justInstalled.Count -gt 0 -and -not $reboot.Count) { $reboot = @('InstallerReported') }
            $reqs = @(& $resolve $fx $kbs $reboot)
            $status = Get-OverallStatus $reqs
        }
    }
    elseif ($Remediate) { Write-Log "Remediation not needed (status $status)." 'OK' }

    $ioc = @()
    if ($HuntIOC) { $ioc = @(Invoke-IOCHunt -IIS $iis -Days $HuntDays) }

    $exposure = if ($status -in 'PATCHED', 'NOT_AFFECTED') { 'N/A' } elseif ($iis.Exposed) { 'EXPOSED (IIS + ASP.NET present)' } else { 'Component present, IIS/ASP.NET not detected' }
    $result = [pscustomobject]@{
        ComputerName    = $env:COMPUTERNAME
        Cve             = $script:Cve
        Status          = $status
        Exposure        = $exposure
        OsKey           = $os.OsKey
        OsName          = $os.ProductName
        OsBuild         = "$($os.Build).$($os.UBR)"
        NetFx4          = $fx.NetFx4Version
        NetFx35         = $fx.Has35
        SystemWeb4      = if ($fx.SystemWeb4Version) { $fx.SystemWeb4Version.ToString() } else { $null }
        SystemWeb2      = if ($fx.SystemWeb2Version) { $fx.SystemWeb2Version.ToString() } else { $null }
        IISVersion      = $iis.Version
        IISExposed      = $iis.Exposed
        RequiredKBs     = (@($reqs | Where-Object { $_.KB } | ForEach-Object { $_.KB } | Sort-Object -Unique) -join ';')
        RebootPending   = [bool]$reboot.Count
        SystemDriveFreeGB = $freeGB
        LowDiskSpace    = $lowDisk
        IOCCount        = @($ioc).Count
        Requirements    = $reqs
        Remediation     = $remediation
        IOCs            = $ioc
        ScriptVersion   = $script:Version
        TimestampUtc    = (Get-Date).ToUniversalTime().ToString('s') + 'Z'
    }

    $lvl = switch ($status) { 'PATCHED' { 'OK' } 'NOT_AFFECTED' { 'OK' } 'VULNERABLE' { 'ERROR' } default { 'WARN' } }
    Write-Log "RESULT: $status | Exposure: $exposure | IOC hits: $(@($ioc).Count)" $lvl

    if ($status -eq 'PATCHED_PENDING_RESTART' -and $Remediate -and $Restart -and -not $WhatIfPreference) {
        Write-Log 'Restarting in 60 seconds to complete the update (-Restart).' 'ACTION'
        & shutdown.exe /r /t 60 /c "NemesIIS ($script:Cve) .NET Framework update - restart required" /d p:2:17 | Out-Null
    }
    return $result
}

function Save-Result {
    param($Result)
    try {
        if (-not (Test-Path -LiteralPath $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $base = Join-Path $OutputPath ("{0}_{1}" -f $env:COMPUTERNAME, $stamp)
        $Result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
        $Result | Select-Object ComputerName, Cve, Status, Exposure, OsKey, OsBuild, NetFx4, NetFx35, SystemWeb4, SystemWeb2, IISVersion, RequiredKBs, RebootPending, SystemDriveFreeGB, LowDiskSpace, IOCCount, TimestampUtc |
            Export-Csv -LiteralPath "$base.csv" -NoTypeInformation -Encoding UTF8
        $script:LogLines | Set-Content -LiteralPath "$base.log" -Encoding UTF8
        if (-not $Quiet) { Write-Host "Results written to $base.(json|csv|log)" -ForegroundColor Gray }
    }
    catch { Write-Warning "Could not write results to ${OutputPath}: $($_.Exception.Message)" }
}

# Allow the file to be dot-sourced by tests without running.
if ($MyInvocation.InvocationName -ne '.') {
    $exit = 3
    try {
        $res = Invoke-NemesIISCheck
        Save-Result $res
        $exit = Get-ExitCode $res.Status
        $res
    }
    catch {
        Write-Log "ERROR: $($_.Exception.Message)" 'ERROR'
        Save-Result ([pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Cve = $script:Cve; Status = 'ERROR'; Error = $_.Exception.Message; TimestampUtc = (Get-Date).ToUniversalTime().ToString('s') + 'Z' })
    }
    exit $exit
}
#endregion
