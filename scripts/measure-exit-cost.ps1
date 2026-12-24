<#
.SYNOPSIS
  Measures what the monitor spends on each kind of exit, against a hypervisor that only records.
.DESCRIPTION
  Runs the exit_cost test of hypervkit-monitor in a release build several times, each in a new process, and prints one
  Markdown table: for each case the median over the runs of the run's median, the lowest and highest run, and the spread
  between samples inside a run. No partition is made and nothing outside the target directory is written.
  Method and how to read it: docs/exit-cost-2026-12-23.md.
.PARAMETER Runs
  How many separate processes to measure in.
.EXAMPLE
  scripts\measure-exit-cost.ps1 -Runs 10
#>
[CmdletBinding()]
param([ValidateRange(1, 100)][int]$Runs = 10)

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

function Get-Load {
    $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    $vms = @(Get-Process -Name 'vmmem*' -ErrorAction SilentlyContinue).Count
    $builds = @(Get-Process -Name 'rustc', 'cargo' -ErrorAction SilentlyContinue).Count
    "processor load $cpu %, vmmem processes $vms, cargo and rustc processes $builds"
}

function Get-Median([double[]]$Values) {
    $s = @($Values | Sort-Object)
    $n = $s.Count
    if ($n % 2) { $s[($n - 1) / 2] } else { ($s[$n / 2 - 1] + $s[$n / 2]) / 2 }
}

cargo test --release -p hypervkit-monitor --lib --no-run
if ($LASTEXITCODE -ne 0) { throw 'the build failed' }

$before = Get-Load
$rows = @()
$env:HYPERVKIT_EXIT_COST = '1'
try {
    for ($run = 1; $run -le $Runs; $run++) {
        $out = cargo test --release -q -p hypervkit-monitor --lib exit_cost -- --nocapture
        if ($LASTEXITCODE -ne 0) { throw "run $run failed: $($out -join "`n")" }
        $rows += @($out | Where-Object { $_ -like 'EXITCOST,*' -and $_ -notlike 'EXITCOST,case,*' } | ForEach-Object {
                $f = $_.Split(',')
                [pscustomobject]@{ Run = $run; Case = $f[1]; Median = [double]$f[2]; P10 = [double]$f[3]; P90 = [double]$f[4] }
            })
        Write-Host "run $run of $Runs done"
    }
}
finally {
    Remove-Item Env:HYPERVKIT_EXIT_COST
}
$after = Get-Load

$cpuName = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name.Trim()
$os = Get-CimInstance Win32_OperatingSystem
''
"date: $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
"commit: $(git rev-parse --short HEAD)"
"processor: $cpuName, $env:NUMBER_OF_PROCESSORS logical"
"system: $($os.Caption) build $($os.BuildNumber)"
"toolchain: $(rustc --version)"
"power plan: $((powercfg /getactivescheme) -join ' ')"
"load before: $before"
"load after: $after"
"runs: $Runs"
''
'| Case | ns per exit | lowest run | highest run | runs apart | p10 to p90 in a run |'
'|---|---:|---:|---:|---:|---:|'
foreach ($case in ($rows | Where-Object Run -eq 1).Case) {
    $of = @($rows | Where-Object Case -eq $case)
    $medians = [double[]]($of.Median)
    $median = Get-Median $medians
    $low = ($medians | Measure-Object -Minimum).Minimum
    $high = ($medians | Measure-Object -Maximum).Maximum
    $within = Get-Median ([double[]]($of | ForEach-Object { 100 * ($_.P90 - $_.P10) / $_.Median }))
    '| {0} | {1:N1} | {2:N1} | {3:N1} | {4:N1} % | {5:N1} % |' -f $case, $median, $low, $high, (100 * ($high - $low) / $median), $within
}
