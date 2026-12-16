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

    & $Py -m recon_demo email-header --file samples/sample_email.eml --format json --out reports/demo_email_header.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo awareness plan --target example.com --out-dir reports/awareness
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not $NoPause) {
        Read-Host "Press Enter to exit" | Out-Null
    }
}
finally {
    Pop-Location
}
