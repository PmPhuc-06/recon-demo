param(
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"
foreach ($arg in $args) {
    if ($arg -eq "--no-pause") { $NoPause = $true }
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot
try {
    $Py = if (Test-Path ".\venv\Scripts\python.exe") { ".\venv\Scripts\python.exe" } else { "python" }
    $UseOffline = -not ((Get-Command dig -ErrorAction SilentlyContinue) -and (Get-Command whois -ErrorAction SilentlyContinue) -and ((Get-Command theHarvester -ErrorAction SilentlyContinue) -or (Get-Command theharvester -ErrorAction SilentlyContinue)))
    $OfflineArgs = @()
    if ($UseOffline) {
        $OfflineArgs = @("--offline")
    }

    & $Py -m recon_demo pipeline --domain example.com $OfflineArgs --format html --out reports/demo_pipeline.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not $NoPause) {
        Read-Host "Press Enter to exit" | Out-Null
    }
}
finally {
    Pop-Location
}
