param(
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"
foreach ($arg in $args) {
    if ($arg -eq "--no-pause") { $NoPause = $true }
}

if ([string]::IsNullOrWhiteSpace($env:RECON_AUTH_TOKEN)) {
    [Console]::Error.WriteLine("RECON_AUTH_TOKEN environment variable must be set before running active lab demo.")
    exit 2
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot
$ServerProc = $null
$DnsProc = $null
try {
    $Py = if (Test-Path ".\venv\Scripts\python.exe") { ".\venv\Scripts\python.exe" } else { "python" }
    $ServerProc = Start-Process -FilePath $Py -ArgumentList @("-m", "http.server", "8080", "--bind", "127.0.0.1") -PassThru -WindowStyle Hidden
    $DnsProc = Start-Process -FilePath $Py -ArgumentList @("scripts/lab_dns_server.py") -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 1
    if ($DnsProc.HasExited) {
        [Console]::Error.WriteLine("lab_dns_server.py exited early (UDP port 127.0.0.1:53 may be in use or require elevated privileges).")
        exit 1
    }

    & $Py -m recon_demo active portscan --target 127.0.0.1 --ports 22,80,443,8080 --authorized --format html --out reports/demo_active_portscan.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo active traceroute --target 127.0.0.1 --authorized --format html --out reports/demo_active_traceroute.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo active dns --domain localhost --type A --server 127.0.0.1 --authorized --format html --out reports/demo_active_dns.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not $NoPause) {
        Read-Host "Press Enter to exit" | Out-Null
    }
}
finally {
    if ($null -ne $DnsProc -and -not $DnsProc.HasExited) {
        Stop-Process -Id $DnsProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $ServerProc -and -not $ServerProc.HasExited) {
        Stop-Process -Id $ServerProc.Id -Force -ErrorAction SilentlyContinue
    }
    Pop-Location
}
