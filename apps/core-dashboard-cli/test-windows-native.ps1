$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Out = Join-Path $Root 'target\core-dashboard-cli\windows-msvc'
$Dashboard = Join-Path $Out 'ozma-dashboard.exe'
$FakeBroker = Join-Path $Out 'fake-dashboard-pipe.exe'
$Pipe = "\\.\pipe\ozmaos-dashboard-$([guid]::NewGuid().ToString('N'))"
$Log = Join-Path $env:TEMP "ozmaos-dashboard-pipe-$([guid]::NewGuid().ToString('N')).log"
$ErrorLog = "$Log.err"
$Report = if ($env:OZMA_DASHBOARD_WINDOWS_REPORT) {
  $env:OZMA_DASHBOARD_WINDOWS_REPORT
} else {
  Join-Path $env:TEMP 'ozmaos-dashboard-windows-smoke.json'
}

Set-Location $Root
& (Join-Path $PSScriptRoot 'build-windows-native.ps1')

$Server = Start-Process -FilePath $FakeBroker -ArgumentList @($Pipe) -PassThru `
  -NoNewWindow -RedirectStandardOutput $Log -RedirectStandardError $ErrorLog
try {
  $Ready = $false
  for ($attempt = 0; $attempt -lt 200; $attempt++) {
    if ((Test-Path $Log) -and (Get-Content -Raw $Log -ErrorAction SilentlyContinue).Contains("ready")) {
      $Ready = $true
      break
    }
    if ($Server.HasExited) { throw "Named Pipe fixture exited early; see $Log and $ErrorLog" }
    Start-Sleep -Milliseconds 25
  }
  if (-not $Ready) { throw "Named Pipe fixture startup timed out; see $Log and $ErrorLog" }

  $Output = & $Dashboard $Pipe
  if ($LASTEXITCODE -ne 0) { throw "Dashboard exited with status $LASTEXITCODE" }
  if ($Output.Count -ne 3 -or $Output[0] -ne 'OzmaOS Core Dashboard (development terminal client)') {
    throw "Unexpected dashboard output: $($Output -join ' | ')"
  }
  $Status = $Output[1].Substring('status: '.Length) | ConvertFrom-Json
  $Setting = $Output[2].Substring('dashboard.view: '.Length) | ConvertFrom-Json
  if ($Status.profile -ne 'org.ozma.indicators/1' -or
      $Status.generation -ne 4 -or $Status.sequence -ne 9 -or
      -not $Status.flags.online -or $Status.flags.muted -or -not $Status.flags.charging) {
    throw "Unexpected status response: $($Output[1])"
  }
  if ($Setting.revision -ne 3 -or $Setting.value.density -ne 'compact') {
    throw "Unexpected dashboard setting: $($Output[2])"
  }

  # Wait on the process handle rather than looking it up by PID: the fixture
  # can exit between the dashboard's final reply and a Wait-Process PID scan.
  if (-not $Server.WaitForExit(5000)) { throw 'Named Pipe fixture did not exit' }
  if ($Server.ExitCode -ne 0) { throw "Named Pipe fixture exited with $($Server.ExitCode)" }
  function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
  }
  $ReportObject = [ordered]@{
    report_version = 1
    evidence_level = 'native-host-tested'
    native_windows_qualification = $false
    result = 'passed'
    transport = 'windows-named-pipe'
    operations = @(30, 5)
    host = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    app_sha256 = Get-Sha256Hex $Dashboard
    provider_dll_sha256 = Get-Sha256Hex (Join-Path $Out 'ozmaos_sdk_abi.dll')
    fixture_sha256 = Get-Sha256Hex $FakeBroker
  }
  $ReportDirectory = Split-Path -Parent $Report
  if ($ReportDirectory) { New-Item -ItemType Directory -Force -Path $ReportDirectory | Out-Null }
  $ReportObject | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Report -Encoding utf8
  Write-Output ($Output -join "`n")
  Write-Output 'core-dashboard-cli native Windows Named Pipe fixture=passed'
  Write-Output "report=$Report"
}
finally {
  if ($Server) {
    $Server.Refresh()
    if (-not $Server.HasExited) {
      try {
        $Server.Kill()
        [void]$Server.WaitForExit(2000)
      } catch { }
    }
  }
  Remove-Item -Force -ErrorAction SilentlyContinue $Log
  Remove-Item -Force -ErrorAction SilentlyContinue $ErrorLog
}
