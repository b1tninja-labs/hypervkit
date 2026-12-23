<#
.SYNOPSIS
  Boots the host's WSL2 kernel once under hypervkit and shows the boot as it happens.

.DESCRIPTION
  Runs `hypervkit run --kernel wsl --initrd builtin-sleeper --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60 --shutdown-after 30`.
  THIS STARTS A HYPERVISOR PARTITION on the machine (256 MiB, 1 vCPU, at most 60 s, no disk, no network), so it refuses
  to run unless -IUnderstand is given. Builds the release binary first if it is missing or older than the sources.

  The whole output (guest serial text and the end-of-run report, both streams) is tee'd to
  docs\demo\boot-<yyyyMMdd-HHmmss>.log; docs\demo\ is git-ignored. At the end it prints the kernel version line, the
  elapsed time and how the run ended.

.PARAMETER IUnderstand
  Required. Acknowledges that a partition is started.
#>
[CmdletBinding()]
param(
    [switch]$IUnderstand
)

$ErrorActionPreference = 'Stop'

if (-not $IUnderstand) {
    Write-Host 'demo-boot.ps1 starts a hypervisor partition (256 MiB, 1 vCPU, 60 s, no disk, no network).'
    Write-Host 'Re-run with -IUnderstand to go ahead.'
    exit 2
}

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$exe = Join-Path $root 'target\release\hypervkit.exe'
$needBuild = -not (Test-Path $exe)
if (-not $needBuild) {
    $built = (Get-Item $exe).LastWriteTimeUtc
    $newest = Get-ChildItem -Path (Join-Path $root 'crates') -Recurse -Include '*.rs', 'Cargo.toml' |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if ($newest -and $newest.LastWriteTimeUtc -gt $built) { $needBuild = $true }
}
if ($needBuild) {
    Write-Host 'Building hypervkit (release)...'
    & cargo build --release -p hypervkit
    if ($LASTEXITCODE -ne 0) { Write-Host 'build failed'; exit 1 }
}

$logDir = Join-Path $root 'docs\demo'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir ('boot-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')

$runArgs = 'run --kernel wsl --initrd builtin-sleeper --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60 --shutdown-after 30'
Write-Host "Running: hypervkit $runArgs"
Write-Host "Log: $log"
Write-Host '--------------------------------------------------'

# cmd merges stderr (the report) into stdout without PowerShell 5.1 turning it into error records.
& cmd.exe /c "`"$exe`" $runArgs 2>&1" | ForEach-Object { $_; Add-Content -Path $log -Encoding UTF8 -Value $_ }
$code = $LASTEXITCODE

Write-Host '--------------------------------------------------'
Write-Host 'Summary'
$text = Get-Content -Path $log
$version = $text | Where-Object { $_ -match 'Linux version' } | Select-Object -First 1
$ended = $text | Where-Object { $_ -match '^ended: ' } | Select-Object -First 1
if ($version) { Write-Host "  kernel : $version" } else { Write-Host '  kernel : (no "Linux version" line seen)' }
if ($ended) { Write-Host "  ended  : $ended" } else { Write-Host '  ended  : (no "ended:" line; the run may not have started)' }
if ($text -contains 'guest powered off') { Write-Host '  ending : guest powered off' }
Write-Host "  exit   : $code (0 ok, 2 usage, 3 boot error, 4 failed run)"
Write-Host "  log    : $log"
exit $code
