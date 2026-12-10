# NemesIIS 2026 Detect & Act

PowerShell detection and remediation for **CVE-2026-142748 "NemesIIS"**: a critical (CVSS 9.8) unauthenticated
remote code execution flaw in the **.NET Framework ASP.NET runtime compilation pipeline**, reachable through IIS.

- MSRC: <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748>
- NVD: <https://nvd.nist.gov/vuln/detail/CVE-2026-142748>
- Listed in **CISA KEV** (added 2026-12-09, due 2026-12-12). Microsoft lists **no workaround**: patch and restart.

> Not affiliated with Microsoft. Test on a non-production server first. Use at your own risk (see LICENSE).

## Tested on

- ✅ **Windows Server 2022**
- ✅ **Windows Server 2025**
- ❌ **Not tested on Windows 11** (or Windows 10). The logic supports them, but they haven't been tested.

Each machine may come back with its own status and dependencies. The .NET Framework version, whether 3.5
is enabled, which updates are installed, pending reboots and free disk space all change the result and
which KB(s) are needed. Run the detection on every server rather than assuming one result applies to all.

## What's affected

| Affected | Not affected |
|---|---|
| .NET Framework **3.5** and **4.6.2 – 4.8.1** | .NET Core / .NET 5+ / ASP.NET Core |
| Windows Server 2016, 2019, 2022, 2025 and Windows 10/11 (see `patches.json`) | |
| Windows Server 2012 / 2012 R2: **no fix published.** Upgrade or isolate | |

Highest risk: servers running **IIS with ASP.NET** (default configuration is enough). Microsoft still recommends
patching every machine with the affected .NET Framework versions.

## Quick start

```powershell
# 1. Detect only (read-only, no admin needed, but admin gives more complete results)
.\NemesIIS-DetectAct.ps1

# 2. Detect + hunt for indicators of compromise
.\NemesIIS-DetectAct.ps1 -HuntIOC

# 3. Preview remediation
.\NemesIIS-DetectAct.ps1 -Remediate -WhatIf

# 4. Patch (elevated), download anything missing from the Microsoft Update Catalog, reboot if needed
.\NemesIIS-DetectAct.ps1 -Remediate -DownloadMissing -Restart
```

If execution policy blocks it: `powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-DetectAct.ps1`.
Runs on Windows PowerShell 5.1 and PowerShell 7.

## Offline package (servers without internet)

Patch binaries are **not** committed to this repo (they are large and Microsoft's terms don't allow
redistribution). Build the package yourself, straight from Microsoft:

```powershell
# On a machine with internet access:
.\Build-OfflinePackage.ps1 -OsKey WS2016,WS2019,WS2022,WS2025     # or no args = every KB in patches.json
.\Build-OfflinePackage.ps1 -KB KB5137287 -ListOnly                # just show the download URLs
```

This creates `Patches\KBxxxxxxx\*.msu` and `Patches\hashes.json`. Each file must carry a valid **Microsoft
Authenticode signature** or it is discarded. Copy the whole folder to your servers, then run
`.\NemesIIS-DetectAct.ps1 -Remediate`. Before installing, the script re-checks the SHA256 and the signature.

## How detection works

1. **OS** from `HKLM\...\Windows NT\CurrentVersion` (build, edition, DisplayVersion) → `osKey` (e.g. `WS2022`).
2. **.NET Framework 4.x** from the `NDP\v4\Full\Release` key → servicing family `4.6.2-4.7.2` / `4.8` / `4.8.1`.
   **.NET 3.5** from `NDP\v3.5\Install`.
3. **Patched?** A component counts as patched if **either** condition holds:
   - `System.Web.dll` (`Framework64\v4.0.30319` / `v2.0.50727`, lowest of 32/64-bit) is **≥ the MSRC fixed build**.
     This also counts later cumulative updates that replace the December 2026 one.
   - the required **KB is installed** (`Get-HotFix` + CBS package store).
4. **Pending restart**: the KB is installed but the old `System.Web.dll` is still on disk and a reboot is pending.
   Running `w3wp.exe` workers keep the vulnerable code loaded until the restart.
5. **Disk space**: warns if the system drive has less than 3 GB free (`-MinFreeSpaceGB`), because the update
   install may fail.
6. **Exposure**: IIS installed + ASP.NET IIS feature (`InetStp\Components`) or managed app pools in
   `applicationHost.config`.

### Statuses and exit codes

| Exit | Status | Meaning |
|---|---|---|
| 0 | `PATCHED` / `NOT_AFFECTED` | Fixed, or no affected .NET Framework present |
| 1 | `VULNERABLE` | Unpatched: install the listed KB(s) |
| 2 | `NO_FIX_AVAILABLE` | Unsupported OS or .NET < 4.6.2: upgrade or isolate |
| 3 | `ERROR` | Script failure (see log) |
| 4 | `PATCHED_PENDING_RESTART` | Restart required to finish |

Results are written to `%ProgramData%\NemesIIS\<COMPUTER>_<timestamp>.json|csv|log` and returned as an
object, so it works with RMM tools, `Invoke-Command`, Intune remediations, SCCM scripts, etc.

## Fleet scan (detection)

```powershell
$servers  = Get-Content .\servers.txt
$sessions = New-PSSession -ComputerName $servers
foreach ($s in $sessions) {   # copy the package (scripts + patches.json [+ Patches\]) to each server
    Invoke-Command -Session $s { New-Item -ItemType Directory C:\Temp\NemesIIS -Force | Out-Null }
    Copy-Item .\* -Destination C:\Temp\NemesIIS -ToSession $s -Recurse -Force
}
$r = Invoke-Command -Session $sessions { & C:\Temp\NemesIIS\NemesIIS-DetectAct.ps1 -Quiet }   # add -Remediate to patch
$r | Select-Object PSComputerName, Status, Exposure, RequiredKBs, RebootPending, IOCCount | Export-Csv fleet.csv -NoTypeInformation
$sessions | Remove-PSSession
```

Remediation installs through DISM (`Add-WindowsPackage`), which works inside remote sessions, unlike `wusa.exe`.

## IOC hunting (`-HuntIOC`)

Read-only, heuristic checks based on public reporting (Huntress, SLCyber, nemesiis.org). **Review every hit
by hand.**

- Dropped files: `C:\Windows\Temp\svchost.exe`, `gp.exe`, `nm-helper.exe`, `KB<digits>.tmp`, `o_??????.txt`, `C:\ProgramData\netsvc\`
- Defender exclusions and scheduled tasks pointing at those locations
- `w3wp.exe` → `vbc.exe` / `cmd.exe` / `powershell.exe` in Security 4688 or Sysmon event 1
- IIS and `HTTPERR` log lines containing `WinSxS`, `aspnet_webadmin`, `/:"`
- `.aspx/.ashx/.config` files created or modified recently in IIS web roots (possible webshells)

If you confirm a compromise, patching alone is **not** enough. Isolate the server, investigate, rotate the
`machineKey` and credentials, and look for persistence.

## Updating the patch table

Microsoft revises the table now and then (it is at revision 2.0). To refresh it, export the CSV from the MSRC
page (Security Updates → Download), then run:

```powershell
.\tools\ConvertFrom-MsrcCsv.ps1 -CsvPath .\data\msrc-CVE-2026-142748.csv
Invoke-Pester .\tests
```

## Repository layout

```
NemesIIS-DetectAct.ps1     detect / remediate / hunt
Build-OfflinePackage.ps1   download + verify patches from the Microsoft Update Catalog
patches.json               OS/.NET -> KB -> fixed build manifest (generated from MSRC CSV)
data\                      MSRC CSV export (source of truth)
tools\                     manifest generator
tests\                     Pester 5 unit tests
Patches\                   (git-ignored) offline .msu packages + hashes.json
```

## Known limitations

- Tested on Windows Server 2022 and 2025 only (see [Tested on](#tested-on)). **Run the remediation on a lab
  server before production.**
- **Disk space:** installs can fail when the system drive is low on space. The script warns when `%SystemDrive%`
  has **less than 3 GB free** (change it with `-MinFreeSpaceGB`) and reports disk-full install errors (0x80070070).
  Free up space first, e.g. `Dism /Online /Cleanup-Image /StartComponentCleanup` or Disk Cleanup.
- `System.Web.dll` version is used as the file-level indicator. If a later Microsoft revision ships the fix in a
  different binary, the KB check still catches it.
- Windows Server 2012/R2 (including ESU customers): no update is listed in MSRC at the time of writing.
- Does not probe the web application over HTTP. A 404/400 response does not prove a server is patched.

## Related work

- [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check): host check, exposure scanner, log hunter
- [corelight/cve-2026-142748](https://github.com/corelight/cve-2026-142748): Zeek/Suricata network detections
- Huntress IoC list: `huntresslabs/threat-intel` → `2026/2026-12/20261210_IoC_NemesIIS.csv`

Beware of fake "PoC" repositories for this CVE. Several have been reported to contain malware.

## License

MIT. See [LICENSE](LICENSE).
