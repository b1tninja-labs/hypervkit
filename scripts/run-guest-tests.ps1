<#
.SYNOPSIS
  Runs the ignored hypervisor-partition tests one at a time, with a timeout and host checks.
.DESCRIPTION
  Covers crates/hypervkit-monitor/tests/linux.rs, crates/hypervkit-whv/tests/*.rs and the test files under crates/hypervkit/tests
  that are listed below. A target named *_cost_real is built with --release; its figures are in its log.
  Each test is built first (cargo test --no-run), then its test executable is started alone with
  --ignored --exact <name> --nocapture, output to a log under $env:TEMP, and killed only if it
  exceeds -TimeoutSeconds. A lock file stops two instances running together.
  Owner-approved envelope (AGENTS.md): 1 partition at a time, <=2 vCPUs, <=256 MiB, <=60 s, no disk/network.
  The script has no parameter for memory or CPU limits; the limits live in the tests.
  Without -IKnowThisStartsPartitions it refuses (except -List, which only reads the sources).
.EXAMPLE
  scripts\run-guest-tests.ps1 -List
  scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter two_processors
#>
[CmdletBinding()]
param(
    [switch]$IKnowThisStartsPartitions,
    [switch]$List,
    [string]$Filter,
    [ValidateRange(10, 600)][int]$TimeoutSeconds = 150
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Static scan: #[ignore ...] followed (within a few lines) by fn name.
$files = @(Get-Item (Join-Path $root 'crates\hypervkit-monitor\tests\linux.rs') -ErrorAction SilentlyContinue) +
         @(Get-ChildItem (Join-Path $root 'crates\hypervkit-whv\tests') -Filter *.rs -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\real_net_probe.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\two_guests.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\multiboot_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\string_mmio_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\multiboot_cli_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\ap_start_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\legacy_devices_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\guest_reset_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\ide_irq_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\serial_stdin_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\multiboot_smp_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\hurd_rehearsal_real.rs') -ErrorAction SilentlyContinue) +
         @(Get-Item (Join-Path $root 'crates\hypervkit\tests\exit_cost_real.rs') -ErrorAction SilentlyContinue)
$tests = @()
foreach ($f in $files) {
    $pkg = if ($f.FullName -match '\\crates\\([^\\]+)\\tests\\') { $Matches[1] } else { continue }
    $lines = Get-Content $f.FullName
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*#\[ignore') {
            for ($j = $i; $j -lt [math]::Min($i + 8, $lines.Count); $j++) {
                if ($lines[$j] -match '^\s*(?:pub\s+)?fn\s+([A-Za-z0-9_]+)\s*\(') {
                    $tests += [pscustomobject]@{ Package = $pkg; Target = $f.BaseName; Name = $Matches[1] }; break
                }
            }
        }
    }
}
if ($Filter) { $tests = @($tests | Where-Object { $_.Name -like "*$Filter*" }) }

if ($List) {
    $tests | ForEach-Object { '{0}::{1}::{2}' -f $_.Package, $_.Target, $_.Name }
    Write-Host "($($tests.Count) ignored tests; nothing was run)"
    exit 0
}
if (-not $IKnowThisStartsPartitions) {
    Write-Error "run-guest-tests: refusing. These tests create hypervisor partitions on this host. Pass -IKnowThisStartsPartitions (or use -List)."
    exit 2
}
if ($tests.Count -eq 0) { Write-Host 'No tests match.'; exit 0 }

# Lock: exclusive open of a lock file, held until exit.
$lockPath = Join-Path $env:TEMP 'hypervkit-guest-tests.lock'
try { $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None') }
catch { Write-Error "run-guest-tests: another instance holds $lockPath; refusing."; exit 3 }
$bytes = [Text.Encoding]::ASCII.GetBytes("pid $PID`n"); $lock.Write($bytes, 0, $bytes.Length); $lock.Flush()

$logDir = Join-Path $env:TEMP ('hypervkit-guest-logs-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $logDir | Out-Null

function Get-HostSet {
    $h = @{}
    foreach ($n in 'vmwp', 'vmmem', 'vmms', 'vmcompute') {
        $h[$n] = @(Get-Process -Name $n -ErrorAction SilentlyContinue | ForEach-Object { $_.Id } | Sort-Object)
    }
    $h
}
function Compare-HostSet($a, $b, $label) {
    $changed = $false
    foreach ($n in $a.Keys) {
        if (($a[$n] -join ',') -ne ($b[$n] -join ',')) {
            $changed = $true
            Write-Warning "${label}: $n pids changed: [$($a[$n] -join ',')] -> [$($b[$n] -join ',')]"
        }
    }
    $changed
}

$summary = @(); $warned = $false
try {
    $before = Get-HostSet
    Write-Host ("host before: " + (($before.Keys | Sort-Object | ForEach-Object { "$_=[$($before[$_] -join ',')]" }) -join ' '))
    $built = @{}
    foreach ($t in $tests) {
        $key = "$($t.Package)/$($t.Target)"
        if (-not $built.ContainsKey($key)) {
            Write-Host "== building $key"
            $ErrorActionPreference = 'Continue'
            # A measurement of the monitor is of a release build; the test refuses any other.
            $profileArgs = @(if ($t.Target -like '*_cost_real') { '--release' })
            $json = & cargo test $profileArgs -p $t.Package --test $t.Target --no-run --message-format=json 2> (Join-Path $logDir "build-$($t.Package)-$($t.Target).log")
            $code = $LASTEXITCODE
            $ErrorActionPreference = 'Stop'
            $exe = $null
            foreach ($l in $json) {
                if ($l -match '"executable":"([^"]+)"' -and $l -match ('"name":"' + [regex]::Escape($t.Target) + '"') -and $l -match '"kind":\["test"\]') { $null = $l -match '"executable":"([^"]+)"'; $exe = $Matches[1] -replace '\\\\', '\' }
            }
            $built[$key] = if ($code -eq 0) { $exe } else { $null }
        }
        $exe = $built[$key]
        $log = Join-Path $logDir "$($t.Package)-$($t.Target)-$($t.Name).log"
        if (-not $exe -or -not (Test-Path $exe)) {
            Write-Warning "build failed or no executable for $key; skipping $($t.Name)"
            $summary += [pscustomobject]@{ Test = "$key::$($t.Name)"; Result = 'BUILD-FAILED'; Seconds = 0 }; continue
        }
        $pre = Get-HostSet
        Write-Host "== running $key::$($t.Name) (timeout ${TimeoutSeconds}s)"
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $p = Start-Process -FilePath $exe -ArgumentList @('--ignored', '--exact', $t.Name, '--nocapture') `
            -RedirectStandardOutput $log -RedirectStandardError ($log + '.err') -NoNewWindow -PassThru
        $null = $p.Handle
        $done = $p.WaitForExit($TimeoutSeconds * 1000)
        if (-not $done) {
            try { $p.Kill() } catch { }
            $p.WaitForExit(5000) | Out-Null
            $res = 'TIMEOUT (killed pid ' + $p.Id + ')'; $warned = $true
        } else { $res = if ($p.ExitCode -eq 0) { 'ok' } else { "FAILED (exit $($p.ExitCode))" } }
        $sw.Stop()
        $post = Get-HostSet
        # Only the vm worker sets are reported on; changes may be our own partition's vmmem/vmwp, so report only.
        if (Compare-HostSet $pre $post $t.Name) { $warned = $true }
        $exeName = [IO.Path]::GetFileNameWithoutExtension($exe)
        $left = @(Get-Process -Name $exeName -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $p.Id -or -not $p.HasExited })
        if ($left.Count) { Write-Warning "test process(es) of this repo still running: $($left.Id -join ',') (not stopped by this script)"; $warned = $true }
        Write-Host ("-- {0}: {1} in {2:N1}s" -f $t.Name, $res, $sw.Elapsed.TotalSeconds)
        $summary += [pscustomobject]@{ Test = "$key::$($t.Name)"; Result = $res; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
    }
    $after = Get-HostSet
    if (Compare-HostSet $before $after 'overall') { $warned = $true }
} finally {
    $lock.Dispose(); Remove-Item $lockPath -ErrorAction SilentlyContinue
}
$summary | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "logs: $logDir"
if ($warned) { Write-Host 'run-guest-tests: finished WITH host warnings (see above).' -ForegroundColor Yellow }
if ($summary | Where-Object { $_.Result -ne 'ok' }) { exit 1 }
exit 0

