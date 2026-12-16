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

    & $Py -m recon_demo doctor
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive dork --domain example.com
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive whois --domain example.com $OfflineArgs --format md --out reports/demo_passive_whois.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive dns --domain example.com --all $OfflineArgs --format md --out reports/demo_passive_dns.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive archive --domain example.com --format md --out reports/demo_passive_archive.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive harvest --domain example.com $OfflineArgs --format md --out reports/demo_passive_harvest.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not $NoPause) {
        Read-Host "Press Enter to exit" | Out-Null
    }
}
finally {
    Pop-Location
}
