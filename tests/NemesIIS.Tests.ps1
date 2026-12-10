# Pester 5 tests for the pure decision logic. Run:  Invoke-Pester .\tests
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    . (Join-Path $root 'NemesIIS-DetectAct.ps1')
    $script:Manifest = Get-Content (Join-Path $root 'patches.json') -Raw | ConvertFrom-Json
    function Resolve-Case($os, $fam, $has35, $sw4, $sw2, $kbs = @(), $reboot = $false) {
        Resolve-Requirements -OsKey $os -NetFx4Family $fam -Has35 $has35 -SystemWeb4Version $sw4 -SystemWeb2Version $sw2 `
            -InstalledKBs $kbs -RebootPending $reboot -Manifest $script:Manifest
    }
}

Describe 'Get-OsKey' {
    It 'maps <type> build <build> to <key>' -ForEach @(
        @{ type = 'Server'; build = 14393; dv = ''; key = 'WS2016' }
        @{ type = 'Server Core'; build = 17763; dv = ''; key = 'WS2019' }
        @{ type = 'Server'; build = 20348; dv = '21H2'; key = 'WS2022' }
        @{ type = 'Server'; build = 26100; dv = '24H2'; key = 'WS2025' }
        @{ type = 'Server'; build = 9600; dv = ''; key = 'WS2012R2' }
        @{ type = 'Client'; build = 26100; dv = '24H2'; key = 'Win11-24H2' }
        @{ type = 'Client'; build = 26320; dv = '26H2'; key = 'Win11-26H2' }
        @{ type = 'Client'; build = 19045; dv = '22H2'; key = 'Win10-22H2' }
        @{ type = 'Client'; build = 17763; dv = '1809'; key = 'Win10-1809' }
    ) { Get-OsKey -InstallationType $type -Build $build -DisplayVersion $dv | Should -Be $key }
}

Describe 'Get-NetFx4Family' {
    It 'release <r> -> <f>' -ForEach @(
        @{ r = 533320; f = '4.8.1' }, @{ r = 533509; f = '4.8.1' }, @{ r = 528449; f = '4.8' },
        @{ r = 461814; f = '4.6.2-4.7.2' }, @{ r = 394802; f = '4.6.2-4.7.2' }, @{ r = 394271; f = 'pre-4.6.2' }
    ) { Get-NetFx4Family -Release $r | Should -Be $f }
    It 'returns null when 4.x is absent' { Get-NetFx4Family -Release 0 | Should -BeNullOrEmpty }
}

Describe 'Every manifest row is reachable' {
    It 'has a 4.x family or 3.5 build on every row' {
        foreach ($u in $script:Manifest.updates) { ($u.netfx4Family -or $u.fixedBuild35) | Should -BeTrue }
    }
}

Describe 'Resolve-Requirements' {
    It 'WS2022 + 4.8 + 3.5 unpatched -> KB5137287 for both components' {
        $r = Resolve-Case 'WS2022' '4.8' $true ([version]'4.8.4700.0') ([version]'2.0.50727.9100')
        $r.Count | Should -Be 2
        $r | ForEach-Object { $_.KB | Should -Be 'KB5137287'; $_.Status | Should -Be 'VULNERABLE' }
        Get-OverallStatus $r | Should -Be 'VULNERABLE'
    }
    It 'WS2022 + 4.8.1 picks KB5137284' {
        (Resolve-Case 'WS2022' '4.8.1' $false ([version]'4.8.9300.0') $null)[0].KB | Should -Be 'KB5137284'
    }
    It 'file version at fixed build -> PATCHED' {
        $r = Resolve-Case 'WS2019' '4.8' $false ([version]'4.8.4813.0') $null
        $r[0].Status | Should -Be 'PATCHED'; Get-OverallStatus $r | Should -Be 'PATCHED'
    }
    It 'later (superseding) build -> PATCHED' {
        (Resolve-Case 'WS2019' '4.8' $false ([version]'4.8.4900.0') $null)[0].Status | Should -Be 'PATCHED'
    }
    It 'KB installed + reboot pending + old file -> PATCHED_PENDING_RESTART' {
        $r = Resolve-Case 'WS2019' '4.6.2-4.7.2' $false ([version]'4.7.4100.0') $null @('KB5137290') $true
        $r[0].Status | Should -Be 'PATCHED_PENDING_RESTART'; Get-OverallStatus $r | Should -Be 'PATCHED_PENDING_RESTART'
    }
    It 'KB installed, no reboot pending -> PATCHED (file may not be revised by this KB)' {
        (Resolve-Case 'WS2019' '4.6.2-4.7.2' $false ([version]'4.7.4100.0') $null @('KB5137290') $false)[0].Status | Should -Be 'PATCHED'
    }
    It 'WS2016 + 4.8 + 3.5 needs KB5137295 (4.8) and KB5134786 (3.5)' {
        $r = Resolve-Case 'WS2016' '4.8' $true ([version]'4.8.4000.0') ([version]'2.0.50727.8900')
        ($r | Where-Object Component -eq 'NetFx4').KB  | Should -Be 'KB5137295'
        ($r | Where-Object Component -eq 'NetFx35').KB | Should -Be 'KB5134786'
        ($r | Where-Object Component -eq 'NetFx35').FixedVersion | Should -Be '2.0.50727.8990'
    }
    It 'Win11 26H1 3.5 uses standalone KB5138063' {
        $r = Resolve-Case 'Win11-26H1' '4.8.1' $true ([version]'4.8.9300.0') ([version]'2.0.50727.9100')
        ($r | Where-Object Component -eq 'NetFx4').KB  | Should -Be 'KB5137297'
        ($r | Where-Object Component -eq 'NetFx35').KB | Should -Be 'KB5138063'
    }
    It 'Win11 26H2 uses 4.8.10011.0 as the fixed build' {
        (Resolve-Case 'Win11-26H2' '4.8.1' $false ([version]'4.8.9366.0') $null)[0].Status | Should -Be 'VULNERABLE'
    }
    It 'WS2012R2 -> NO_FIX_AVAILABLE' {
        $r = Resolve-Case 'WS2012R2' '4.8' $true ([version]'4.8.4000.0') ([version]'2.0.50727.8900')
        Get-OverallStatus $r | Should -Be 'NO_FIX_AVAILABLE'
    }
    It '.NET 4.6.1 -> NO_FIX_AVAILABLE' {
        Get-OverallStatus (Resolve-Case 'WS2016' 'pre-4.6.2' $false ([version]'4.6.1000.0') $null) | Should -Be 'NO_FIX_AVAILABLE'
    }
    It 'VULNERABLE takes precedence over NO_FIX' {
        $r = Resolve-Case 'WS2019' 'pre-4.6.2' $true ([version]'4.6.1.0') ([version]'2.0.50727.1')
        Get-OverallStatus $r | Should -Be 'VULNERABLE'
    }
    It 'no .NET Framework -> NOT_AFFECTED' {
        Get-OverallStatus (Resolve-Case 'WS2022' $null $false $null $null) | Should -Be 'NOT_AFFECTED'
    }
}

Describe 'Get-ExitCode' {
    It '<s> -> <c>' -ForEach @(
        @{ s = 'PATCHED'; c = 0 }, @{ s = 'NOT_AFFECTED'; c = 0 }, @{ s = 'VULNERABLE'; c = 1 },
        @{ s = 'NO_FIX_AVAILABLE'; c = 2 }, @{ s = 'ERROR'; c = 3 }, @{ s = 'PATCHED_PENDING_RESTART'; c = 4 }
    ) { Get-ExitCode $s | Should -Be $c }
}
