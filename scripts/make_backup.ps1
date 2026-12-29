param(
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"
foreach ($arg in $args) {
    if ($arg -eq "--no-pause") { $NoPause = $true }
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot
$ServerProc = $null
$DnsProc = $null
$PrevAuthToken = $env:RECON_AUTH_TOKEN
$TempTokenSet = $false

try {
    $Py = if (Test-Path ".\venv\Scripts\python.exe") { ".\venv\Scripts\python.exe" } else { "python" }
    New-Item -ItemType Directory -Force -Path "reports/backup" | Out-Null
    New-Item -ItemType Directory -Force -Path "reports/backup/awareness" | Out-Null

    # 1. Passive individual modules (offline)
    & $Py -m recon_demo passive whois --domain example.com --offline --format json --out reports/backup/passive_whois.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo passive whois --domain example.com --offline --format md --out reports/backup/passive_whois.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive dns --domain example.com --all --offline --format json --out reports/backup/passive_dns.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo passive dns --domain example.com --all --offline --format md --out reports/backup/passive_dns.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive archive --domain example.com --format json --out reports/backup/passive_archive.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo passive archive --domain example.com --format md --out reports/backup/passive_archive.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo passive harvest --domain example.com --offline --format json --out reports/backup/passive_harvest.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo passive harvest --domain example.com --offline --format md --out reports/backup/passive_harvest.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # 2. Full passive pipeline (offline -> json, md, html)
    & $Py -m recon_demo pipeline --domain example.com --offline --format json --out reports/backup/pipeline_example.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo report --input reports/backup/pipeline_example.json --format md --out reports/backup/pipeline_example.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo report --input reports/backup/pipeline_example.json --format html --out reports/backup/pipeline_example.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # 3. Active lab demo (scoped 127.0.0.1 + temporary http.server:8080)
    if ([string]::IsNullOrWhiteSpace($env:RECON_AUTH_TOKEN)) {
        $env:RECON_AUTH_TOKEN = "backup-lab-token"
        $TempTokenSet = $true
    }
    $ServerProc = Start-Process -FilePath $Py -ArgumentList @("-m", "http.server", "8080", "--bind", "127.0.0.1") -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 1

    & $Py -m recon_demo active portscan --target 127.0.0.1 --ports 22,80,443,8080 --authorized --format json --out reports/backup/active_lab_portscan.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo active portscan --target 127.0.0.1 --ports 22,80,443,8080 --authorized --format html --out reports/backup/active_lab_portscan.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo active traceroute --target 127.0.0.1 --authorized --format json --out reports/backup/active_lab_traceroute.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo active traceroute --target 127.0.0.1 --authorized --format html --out reports/backup/active_lab_traceroute.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $DnsProc = Start-Process -FilePath $Py -ArgumentList @("scripts/lab_dns_server.py") -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 700
    if ($DnsProc.HasExited) {
        [Console]::Error.WriteLine("lab_dns_server.py exited early (UDP port 127.0.0.1:53 may be in use or require elevated privileges).")
        exit 1
    }
    & $Py -m recon_demo active dns --domain localhost --type A --server 127.0.0.1 --authorized --format json --out reports/backup/active_lab_dns.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo active dns --domain localhost --type A --server 127.0.0.1 --authorized --format html --out reports/backup/active_lab_dns.html
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # 4. Email header and awareness plan
    & $Py -m recon_demo email-header --file samples/sample_email.eml --format json --out reports/backup/email_header.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Py -m recon_demo email-header --file samples/sample_email.eml --format md --out reports/backup/email_header.md
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Py -m recon_demo awareness plan --target example.com --out-dir reports/backup/awareness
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
    if ($TempTokenSet) {
        if ($null -eq $PrevAuthToken) {
            Remove-Item Env:RECON_AUTH_TOKEN -ErrorAction SilentlyContinue
        }
        else {
            $env:RECON_AUTH_TOKEN = $PrevAuthToken
        }
    }
    Pop-Location
}
