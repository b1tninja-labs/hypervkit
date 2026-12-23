<#
.SYNOPSIS
Converts a PPM snapshot from `hypervkit run --fb-snapshot` to PNG, optionally opening it.
.DESCRIPTION
Calls scripts\ppm2png.py (Python 3.12+, standard library only) with an argument array.
Starts no partition and touches nothing but the output file. Refuses to replace an
existing output unless -Force. -Watch re-converts when the input changes, polling every
second for at most -MaxIterations polls (default 600).
.EXAMPLE
scripts\view-snapshot.ps1 boot.ppm boot.png -Open
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)][string]$Path,
    [Parameter(Mandatory, Position = 1)][string]$Output,
    [switch]$Force,
    [switch]$Open,
    [switch]$Watch,
    [ValidateRange(1, 100000)][int]$MaxIterations = 600
)
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'ppm2png.py'
$py = Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $py) { [Console]::Error.WriteLine('python not found on PATH'); exit 2 }
$common = @('-I', $script, $Path, $Output)
if ($Force) { $common += '--force' }

if ($Watch) {
    & $py.Source @common
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if ($Open) { Invoke-Item -LiteralPath $Output }
    # The file now exists and is ours; watch for changes only.
    & $py.Source -I $script $Path $Output --force --watch --since-now --max-iterations $MaxIterations
    exit $LASTEXITCODE
}
& $py.Source @common
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($Open) { Invoke-Item -LiteralPath $Output }
