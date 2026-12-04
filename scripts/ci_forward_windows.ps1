# Live check of --forwarded on Windows: copies process creation events (4688) from the Security log
# into a file, as a shipper would, and checks that tracecheck tells a working copy from one that
# loses them. Needs an elevated prompt with Process Creation auditing and command-line logging on
# (see `tracecheck rules`). Usage: ci_forward_windows.ps1 .\tracecheck.exe
param([string]$Bin = ".\tracecheck.exe")
$ErrorActionPreference = "Stop"
$bin = (Resolve-Path $Bin).Path
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("tc-forward-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory $tmp | Out-Null

function Fail($message) {
    Write-Host "FAIL: $message"
    exit 1
}

# Appends each new Security event, except those with the ID in $drop, as one line of XML.
$ship = {
    param($out, $since, $drop)
    $stream = [IO.File]::Open($out, "Append", "Write", "ReadWrite")
    $writer = New-Object IO.StreamWriter($stream)
    $last = 0
    while ($true) {
        $events = Get-WinEvent -FilterHashtable @{LogName = "Security"; Id = 4688, 4689; StartTime = $since } -ErrorAction SilentlyContinue |
            Sort-Object RecordId
        foreach ($e in $events) {
            if ($e.RecordId -gt $last) {
                $last = $e.RecordId
                if ($e.Id -ne $drop) { $writer.WriteLine(($e.ToXml() -replace "[\r\n]+", " ")) }
            }
        }
        $writer.Flush()
        Start-Sleep -Milliseconds 500
    }
}

$jobs = @()
try {
    foreach ($case in @{ Name = "complete"; Drop = 0; Want = "yes" }, @{ Name = "incomplete"; Drop = 4688; Want = "no" }) {
        $copy = Join-Path $tmp "$($case.Name).xml.log"
        New-Item -ItemType File $copy | Out-Null
        $job = Start-Job -ScriptBlock $ship -ArgumentList $copy, (Get-Date), $case.Drop
        $jobs += $job
        Start-Sleep 5
        $report = Join-Path $tmp "$($case.Name).json"
        & $bin verify --level safe --only "win-exec-cmd,win-discovery-whoami" --timeout 15s --forwarded $copy `
            --forward-timeout 40s --fail-on-unforwarded --format json --out $report | Out-Host
        $code = $LASTEXITCODE
        Stop-Job $job
        if (-not (Test-Path $report)) { Fail "verify wrote no report" }
        $results = @((Get-Content $report -Raw | ConvertFrom-Json).results)
        $got = ($results | ForEach-Object { "$($_.id): $($_.status), forwarded=$($_.forwarded)" }) -join "; "
        Write-Host "$($case.Name) copy: $got (exit $code)"
        if ($results.Count -ne 2 -or @($results | Where-Object { $_.status -ne "covered" -or $_.forwarded -ne $case.Want }).Count) {
            $results | ForEach-Object { Write-Host "$($_.id) $($_.detail) $($_.forwarded_detail)" }
            Receive-Job $job
            Fail "expected covered and forwarded=$($case.Want) for the $($case.Name) copy"
        }
        if (($code -eq 0) -ne ($case.Want -eq "yes")) { Fail "--fail-on-unforwarded gave exit code $code" }
    }
    Write-Host "forwarding checks passed"
}
finally {
    foreach ($j in $jobs) { Remove-Job $j -Force -ErrorAction SilentlyContinue }
}
exit 0
