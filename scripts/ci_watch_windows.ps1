# Live check of `watch` on Windows: it must refuse to run when Windows would
# report nothing, report a decoy read, and kill the reader in kill mode.
# Needs an elevated prompt on a disposable machine (changes audit policy).
# Usage: ci_watch_windows.ps1 .\tracecheck.exe
param([string]$Bin = ".\tracecheck.exe")
$ErrorActionPreference = "Stop"
$bin = (Resolve-Path $Bin).Path
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("tc-ci-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $tmp | Out-Null
$dir = Join-Path $tmp "decoys"
Set-Location $tmp
$decoy = Join-Path $dir "passwords.txt"
$log = Join-Path $tmp "alerts.jsonl"

function Fail($message) {
    Write-Host "FAIL: $message"
    Get-ChildItem $tmp -File | ForEach-Object { Write-Host "--- $($_.Name)"; Get-Content $_.FullName }
    exit 1
}

function Start-Watch($name, $mode, $duration) {
    Remove-Item $log -ErrorAction SilentlyContinue
    $p = Start-Process $bin -ArgumentList "watch", "--dir", "decoys", "--contain", $mode, "--log", $log, "--duration", $duration `
        -PassThru -NoNewWindow -RedirectStandardError "$tmp\$name.err.txt" -RedirectStandardOutput "$tmp\$name.out.txt"
    $null = $p.Handle # keeps ExitCode readable after the process ends
    return $p
}

function Wait-Ready($name, $watch) {
    foreach ($i in 1..120) {
        if (Select-String -Path "$tmp\$name.err.txt" -Pattern "^ready" -Quiet) { return }
        if ($watch.HasExited) { Fail "watch exited before it was ready ($name)" }
        Start-Sleep -Milliseconds 500
    }
    Fail "watch did not become ready ($name)"
}

function Wait-Alert($action) {
    foreach ($i in 1..60) {
        if ((Test-Path $log) -and (Select-String -Path $log -Pattern "passwords\.txt.*`"action`":`"$action`"" -Quiet)) { return }
        Start-Sleep -Milliseconds 500
    }
    Fail "no alert with action $action"
}

# 1. With File System auditing off, event 4663 is never written.
auditpol /set /subcategory:"File System" /success:disable | Out-Null
$w = Start-Watch "off" "alert" "5s"
if (-not $w.WaitForExit(60000)) { Fail "watch did not exit with auditing off" }
if ($w.ExitCode -eq 0) { Fail "watch started although File System auditing is off" }
if (-not (Select-String -Path "$tmp\off.err.txt" -Pattern "File System" -Quiet)) { Fail "no hint about the audit setting" }
Write-Host "ok: refuses to run when auditing is off"
auditpol /set /subcategory:"File System" /success:enable | Out-Null

# 2. alert: a read is reported and the reader is left alone.
$w = Start-Watch "alert" "alert" "40s"
Wait-Ready "alert" $w
powershell.exe -NoProfile -Command "Get-Content -LiteralPath '$decoy' | Out-Null"
Wait-Alert "allowed"
if (-not $w.WaitForExit(90000)) { Fail "watch did not stop after its duration" }
if (Test-Path $decoy) { Fail "decoys were not removed on exit" }
Write-Host "ok: alert"

# 3. kill: the reading process is terminated.
$w = Start-Watch "kill" "kill" "45s"
Wait-Ready "kill" $w
$reader = Start-Process powershell.exe -ArgumentList "-NoProfile", "-Command", "Get-Content -LiteralPath '$decoy' | Out-Null; Start-Sleep 120" -PassThru -NoNewWindow
if (-not $reader.WaitForExit(30000)) { $reader.Kill(); Fail "reader was not killed" }
Wait-Alert "killed"
if (-not $w.WaitForExit(90000)) { Fail "watch did not stop after its duration" }
Write-Host "ok: kill"

auditpol /set /subcategory:"File System" /success:disable | Out-Null
Set-Location ([IO.Path]::GetTempPath())
Remove-Item $tmp -Recurse -Force
Write-Host "watch: all live checks passed"
exit 0
