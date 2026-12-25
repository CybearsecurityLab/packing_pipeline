<#
.SYNOPSIS
Sets up a Windows 10/11 x64 packing host for all packers of manifest/packer_corpus.yaml.

.DESCRIPTION
Run it in an elevated PowerShell, from a clone of the repository:

    powershell -ExecutionPolicy Bypass -File ops\setup_windows_packer.ps1 -PackedRoot D:\benign_packed

Can be run again at any time: whatever is already there is left alone. -Check changes nothing and only reports.
PEzor needs Linux. By default it is set up in WSL; use -SkipWsl if a Linux machine does PEzor (ops/setup_linux_packer.sh).
Manual parts (login, desktop, detectors) are listed at the end and explained in INSTALLATION.md.
#>
[CmdletBinding()]
param(
    [string]$PackedRoot,
    [int]$WslMemoryGB = 0,      # 0: half of the RAM
    [switch]$SkipWsl,
    [switch]$Check
)
$ErrorActionPreference = 'Stop'
$Repo = Split-Path $PSScriptRoot -Parent
$Distro = 'Ubuntu-26.04'        # the manifest calls this exact name
$env:WSL_UTF8 = '1'
$Scoop = Join-Path $env:USERPROFILE 'scoop'
$Shims = Join-Path $Scoop 'shims'
if ($env:Path -notlike "*$Shims*") { $env:Path = "$Shims;$env:Path" }

# Versions the published corpus was packed with. Others may work; Go and NASM change what amber_v2.0 produces.
$Apps = [ordered]@{
    'git' = $null; 'git-lfs' = $null; 'uv' = $null; 'go' = '1.27.5'; 'nasm' = '3.02'
    'extras/vcredist2005' = $null; 'extras/vcredist2008' = $null; 'extras/vcredist2010' = $null
    'extras/vcredist2012' = $null; 'extras/vcredist2013' = $null; 'extras/vcredist2022' = $null
}
$script:Bad = 0
$script:Reboot = $false

function Say($text) { Write-Host "`n== $text" }
function Report($ok, $what, $note) {
    if ($ok) { Write-Host "ok       $what" } else { $script:Bad++; Write-Host "MISSING  $what$(if ($note) { ": $note" })" }
}
function Run {     # an external program; its exit code decides, not what it writes to stderr
    param([string]$Program, [string[]]$Arguments)
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $Program @Arguments 2>&1 | ForEach-Object { Write-Host "$_" } } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "$Program $($Arguments -join ' ') ended with exit code $LASTEXITCODE" }
}
function Registry($path, $name) { (Get-ItemProperty $path -ErrorAction SilentlyContinue).$name }
function SetRegistry($path, $name, $value) {
    if ((Registry $path $name) -eq $value) { return }
    if (-not (Test-Path $path)) { New-Item $path -Force | Out-Null }
    Set-ItemProperty $path $name $value -Type DWord
}
function Installed($app) { Test-Path (Join-Path $Scoop "apps\$(Split-Path $app -Leaf)\current") }
function VersionOf($app) {
    $link = Get-Item (Join-Path $Scoop "apps\$(Split-Path $app -Leaf)\current") -ErrorAction SilentlyContinue
    if ($link) { Split-Path @($link.Target)[0] -Leaf }
}
function Excluded($folder) {
    $folder = $folder.TrimEnd('\')
    [bool](@((Get-MpPreference).ExclusionPath) | Where-Object { $_ -and ("$folder\" -like "$($_.TrimEnd('\'))\*") })
}
function HasDistro { @(& wsl.exe -l -q 2>$null | ForEach-Object { "$_".Trim([char]0, ' ', "`r") }) -contains $Distro }
function PointerFiles {   # Git LFS files that were never downloaded: a short text instead of the program
    @(Get-ChildItem (Join-Path $Repo 'packers') -Recurse -File -Include *.exe, *.dll -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -lt 200 } |
        Where-Object { (Get-Content $_.FullName -TotalCount 1) -like 'version https://git-lfs*' })
}

$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run it in an elevated PowerShell (Run as administrator).' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'Needs 64-bit Windows.' }
$Folders = @($Repo); if ($PackedRoot) { $Folders += [IO.Path]::GetFullPath($PackedRoot) }

if (-not $Check) {
    Say 'Windows Defender exclusions (before anything is downloaded)'
    foreach ($f in $Folders) {
        New-Item -ItemType Directory -Force $f | Out-Null
        if (-not (Excluded $f)) { Add-MpPreference -ExclusionPath $f }
    }

    Say 'Windows settings: long paths, no sleep, no automatic updates or restarts'
    SetRegistry 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'LongPathsEnabled' 1
    SetRegistry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 1
    foreach ($s in 'standby-timeout-ac', 'hibernate-timeout-ac', 'monitor-timeout-ac') { Run 'powercfg.exe' @('/change', $s, '0') }

    if ((Get-WindowsOptionalFeature -Online -FeatureName NetFx3).State -ne 'Enabled') {
        Say '.NET Framework 3.5 (several old GUI packers need it)'
        if ((Enable-WindowsOptionalFeature -Online -FeatureName NetFx3 -All -NoRestart).RestartNeeded) { $script:Reboot = $true }
    }

    if (-not (Test-Path (Join-Path $Shims 'scoop.ps1'))) {
        Say 'Scoop'
        $installer = Join-Path $env:TEMP 'install_scoop.ps1'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing https://get.scoop.sh -OutFile $installer
        Run 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $installer, '-RunAsAdmin')
    }
    $scoopCmd = Join-Path $Shims 'scoop.cmd'
    foreach ($app in $Apps.Keys) {
        if (Installed $app) { continue }
        Say "$app"
        if ($app -like 'extras/*' -and -not (Test-Path (Join-Path $Scoop 'buckets\extras'))) { Run $scoopCmd @('bucket', 'add', 'extras') }
        $wanted = if ($Apps[$app]) { "$app@$($Apps[$app])" } else { $app }
        Run $scoopCmd @('install', $wanted)
        if (-not (Installed $app)) { throw "Scoop did not install $app" }
    }

    # amber_v2.0 ignores PATH and looks for NASM only here.
    $nasm = Join-Path $env:LOCALAPPDATA 'bin\NASM'
    if (-not (Test-Path (Join-Path $nasm 'nasm.exe'))) {
        Say 'NASM link for amber_v2.0'
        New-Item -ItemType Directory -Force (Split-Path $nasm) | Out-Null
        if (Test-Path $nasm) { throw "$nasm exists but has no nasm.exe; remove it by hand" }
        New-Item -ItemType Junction $nasm -Target (Join-Path $Scoop 'apps\nasm\current') | Out-Null
    }

    Say 'packer programs (private submodule, Git LFS) and Python environment'
    $git = Join-Path $Shims 'git.exe'
    Push-Location $Repo
    try {
        if (-not (Test-Path 'packers\upx\upx.exe')) { Run $git @('lfs', 'install'); Run $git @('submodule', 'update', '--init', '--recursive') }
        if ((PointerFiles).Count) { Run $git @('-C', 'packers', 'lfs', 'pull') }
        Run (Join-Path $Shims 'uv.exe') @('sync')
    } finally { Pop-Location }

    if (-not $SkipWsl) {
        Say 'WSL and PEzor'
        $config = Join-Path $env:USERPROFILE '.wslconfig'
        if (-not (Test-Path $config)) {   # an existing file is yours and stays as it is
            $ram = [int]((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
            $gb = if ($WslMemoryGB) { $WslMemoryGB } else { [Math]::Max(8, [int]($ram / 2)) }
            [IO.File]::WriteAllText($config, "[wsl2]`r`nmemory=${gb}GB`r`nswap=16GB`r`n")
        }
        if (-not (HasDistro)) {
            Run 'wsl.exe' @('--install', '-d', $Distro, '--no-launch')
            if (-not (HasDistro)) { $script:Reboot = $true }
        }
        if ($script:Reboot) {
            Write-Host "`nRestart Windows now and run this script again; it continues where it stopped."
            exit 3
        }
        $linux = (& wsl.exe -d $Distro -u root -- wslpath -a ($Repo -replace '\\', '/')) | Select-Object -Last 1
        if (-not $linux) { throw "WSL cannot reach $Repo" }
        Run 'wsl.exe' @('-d', $Distro, '-u', 'root', '--', 'bash', "$($linux.Trim())/ops/setup_linux_packer.sh", '--only', 'pezor')
    }
}

Say 'check'
foreach ($f in $Folders) { Report (Excluded $f) "Defender leaves $f alone" }
Report ((Registry 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'LongPathsEnabled') -eq 1) 'long paths'
Report ((Registry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate') -eq 1) 'no automatic updates'
Report ((Get-WindowsOptionalFeature -Online -FeatureName NetFx3).State -eq 'Enabled') '.NET Framework 3.5'
foreach ($app in $Apps.Keys) {
    $v = VersionOf $app
    Report ([bool]$v) "$app $v"
    if ($v -and $Apps[$app] -and $v -ne $Apps[$app]) { Write-Host "NOTE     $app $v differs from $($Apps[$app]), which made the published files" }
}
Report (Test-Path (Join-Path $env:LOCALAPPDATA 'bin\NASM\nasm.exe')) 'NASM where amber_v2.0 looks for it'
$python = Join-Path $Repo '.venv\Scripts\python.exe'
Report (Test-Path $python) 'Python environment'
$lfs = PointerFiles
Report ($lfs.Count -eq 0) 'packer programs downloaded by Git LFS' "$($lfs.Count) are only pointers, first: $(if ($lfs) { $lfs[0].FullName })"
if (Test-Path $python) {
    $code = 'import pathlib, yaml; c = yaml.safe_load(open(''manifest/packer_corpus.yaml'', encoding=''utf-8'')); m = [d[''packer_name''] for d in c[''definitions''] if not pathlib.Path(d[''binary_path'']).exists()]; print(len(c[''definitions'']), ''packers, not found:'', '', ''.join(m) or ''none'')'
    Push-Location $Repo
    try { $found = "$(& $python -X utf8 -c $code)" } finally { Pop-Location }
    Report ($found -like '*none') "manifest: $found"
}
if (-not $SkipWsl) {
    if (HasDistro) {
        $linux = "$((& wsl.exe -d $Distro -u root -- wslpath -a ($Repo -replace '\\', '/')) | Select-Object -Last 1)".Trim()
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $out = & wsl.exe -d $Distro -u root -- bash "$linux/ops/setup_linux_packer.sh" --only pezor --check 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE; $ErrorActionPreference = $old
        Report ($code -eq 0) 'PEzor in WSL' (($out | Where-Object { $_ -match 'MISSING|ERROR' }) -join '; ')
    } else { Report $false "WSL distribution $Distro" }
}

Say 'by hand (see INSTALLATION.md)'
foreach ($d in 'die_win64_portable_3.10_x64\diec.exe', 'capa-v9.3.1-windows\capa.exe', 'manalyze\manalyze.exe') {
    Write-Host "$(if (Test-Path (Join-Path $Repo "detectors\$d")) { 'ok      ' } else { 'to do   ' }) detectors\$d (only for utils/pack_verifier.py)"
}
$screen = Get-CimInstance Win32_VideoController | Where-Object CurrentHorizontalResolution | Select-Object -First 1
Write-Host "$(if ($screen.CurrentHorizontalResolution -eq 1920 -and $screen.CurrentVerticalResolution -eq 1080) { 'ok      ' } else { 'to do   ' }) screen 1920x1080 at 100 % (now $($screen.CurrentHorizontalResolution)x$($screen.CurrentVerticalResolution)), logged in and unlocked while GUI packers run"

if ($script:Bad) { Write-Host "`n$($script:Bad) problem(s)."; exit 1 }
Write-Host "`nEverything is in place."
if ($script:Reboot) { Write-Host 'Restart Windows before packing.' }
exit 0
