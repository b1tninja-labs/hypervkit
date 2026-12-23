<#
.SYNOPSIS
  Runs the four hypervkit gates in order and stops at the first failure.
.DESCRIPTION
  cargo fmt --check; cargo clippy --all-targets -D warnings; cargo test (non-ignored only);
  cargo doc --no-deps with RUSTDOCFLAGS='-D warnings' for that child only.
  Never runs ignored (partition) tests. No network use beyond what cargo itself needs.
  With -IncludeViewer, then the same four gates for crates/hypervkit-viewer (excluded from the workspace,
  own Cargo.lock) through --manifest-path, plus a build of it.
.PARAMETER Package
  Restrict every step to these packages (-p). Default: the whole workspace.
.PARAMETER IncludeViewer
  Also gate crates/hypervkit-viewer, which is not a workspace member. The viewer steps always cover the
  whole viewer crate, whatever -Package says.
.EXAMPLE
  scripts\gate.ps1
  scripts\gate.ps1 -Package hypervkit-pci
#>
[CmdletBinding()]
param([string[]]$Package, [switch]$IncludeViewer)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $root 'Cargo.toml'
if (-not (Test-Path $manifest) -or -not (Select-String -Path $manifest -Pattern '^\s*\[workspace\]' -Quiet)) {
    Write-Error "gate: $root has no workspace Cargo.toml; refusing."; exit 2
}
$top = (& git -C $root rev-parse --show-toplevel 2>$null)
if (-not $top -or ((Resolve-Path $top).Path.TrimEnd('\','/') -ne (Resolve-Path $root).Path.TrimEnd('\','/'))) {
    Write-Error "gate: git toplevel '$top' is not the hypervkit root '$root'; refusing."; exit 2
}
if ((Get-Location).Path.TrimEnd('\') -ne (Resolve-Path $root).Path.TrimEnd('\')) {
    Write-Error "gate: run from the repo root ($root); current directory is $((Get-Location).Path)."; exit 2
}

$scope = if ($Package) { @($Package | ForEach-Object { '-p'; $_ }) } else { @('--workspace') }
$fmtScope = if ($Package) { $scope } else { @() }
$steps = @(
    @{ Name = 'fmt';    Args = @('fmt') + $fmtScope + @('--check') },
    @{ Name = 'clippy'; Args = @('clippy') + $scope + @('--all-targets', '--', '-D', 'warnings') },
    @{ Name = 'test';   Args = @('test') + $scope },
    @{ Name = 'doc';    Args = @('doc') + $scope + @('--no-deps'); Env = @{ RUSTDOCFLAGS = '-D warnings' } }
)

if ($IncludeViewer) {
    $vm = @('--manifest-path', 'crates/hypervkit-viewer/Cargo.toml')
    $steps += @(
        @{ Name = 'viewer fmt';    Args = @('fmt', '--check') + $vm },
        @{ Name = 'viewer clippy'; Args = @('clippy') + $vm + @('--all-targets', '--', '-D', 'warnings') },
        @{ Name = 'viewer test';   Args = @('test') + $vm },
        @{ Name = 'viewer doc';    Args = @('doc') + $vm + @('--no-deps'); Env = @{ RUSTDOCFLAGS = '-D warnings' } },
        @{ Name = 'viewer build';  Args = @('build') + $vm }
    )
}

$results = @()
$failed = $false
foreach ($s in $steps) {
    Write-Host "== gate: cargo $($s.Args -join ' ')"
    $saved = @{}
    if ($s.Env) { foreach ($k in $s.Env.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k, 'Process'); [Environment]::SetEnvironmentVariable($k, $s.Env[$k], 'Process') } }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $ErrorActionPreference = 'Continue'
        & cargo @($s.Args)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = 'Stop'
        foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], 'Process') }
    }
    $sw.Stop()
    $ok = ($code -eq 0)
    $results += [pscustomobject]@{ Step = $s.Name; Result = $(if ($ok) { 'ok' } else { "FAILED (exit $code)" }); Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
    Write-Host ("-- {0}: {1} in {2:N1}s" -f $s.Name, $results[-1].Result, $sw.Elapsed.TotalSeconds)
    if (-not $ok) { $failed = $true; Write-Host "gate: STOPPED at step '$($s.Name)'; later steps not run." -ForegroundColor Red; break }
}
Write-Host "`n== gate summary"
$results | Format-Table -AutoSize | Out-String | Write-Host
if ($failed) { exit 1 }
Write-Host "gate: all $($steps.Count) steps passed." -ForegroundColor Green
exit 0
