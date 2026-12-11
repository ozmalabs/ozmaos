$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Out = Join-Path $Root 'target\core-dashboard-cli\windows-msvc'
$Dashboard = Join-Path $Out 'ozma-dashboard.exe'
$AuthenticatedBroker = Join-Path $Out 'authenticated-dashboard-pipe.exe'
$Manifest = Join-Path $PSScriptRoot 'app-manifest.json'
$InvalidManifest = Join-Path $env:TEMP "ozmaos-dashboard-invalid-manifest-$([guid]::NewGuid().ToString('N')).json"
$SettingsFile = Join-Path $env:TEMP "ozmaos-dashboard-settings-$([guid]::NewGuid().ToString('N')).json"
$Pipe = "\\.\pipe\ozmaos-dashboard-$([guid]::NewGuid().ToString('N'))"
$Log = Join-Path $env:TEMP "ozmaos-dashboard-pipe-$([guid]::NewGuid().ToString('N')).log"
$ErrorLog = "$Log.err"
$Report = if ($env:OZMA_DASHBOARD_WINDOWS_REPORT) {
  $env:OZMA_DASHBOARD_WINDOWS_REPORT
} else {
  Join-Path $env:TEMP 'ozmaos-dashboard-windows-smoke.json'
}
$PreserveDiagnostics = $false

Set-Location $Root
& (Join-Path $PSScriptRoot 'build-windows-native.ps1')

function Get-Sha256Hex([string]$Path) {
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}
$DashboardSha256 = Get-Sha256Hex $Dashboard

# A required capability the host cannot provide must deny launch before the child exists.
$BadManifestObject = Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json
$BadManifestObject.required_capabilities += 'org.ozma.capability.unavailable'
$BadManifestObject | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $InvalidManifest -Encoding utf8
$BadPipe = "\\.\pipe\ozmaos-dashboard-deny-$([guid]::NewGuid().ToString('N'))"
$DeniedOutput = @(& $AuthenticatedBroker $BadPipe $Dashboard $InvalidManifest $SettingsFile $DashboardSha256 2>&1)
$DeniedExitCode = $LASTEXITCODE
if ($DeniedExitCode -ne 3 -or
    -not (($DeniedOutput -join "`n").Contains('missing required capability')) -or
    (($DeniedOutput -join "`n").Contains('child-launched'))) {
  throw 'Missing required capability did not deny launch before app execution'
}

$Server = Start-Process -FilePath $AuthenticatedBroker -ArgumentList @(
  $Pipe, "`"$Dashboard`"", "`"$Manifest`"", "`"$SettingsFile`"", $DashboardSha256) -PassThru `
  -NoNewWindow -RedirectStandardOutput $Log -RedirectStandardError $ErrorLog
try {
  $Ready = $false
  for ($attempt = 0; $attempt -lt 200; $attempt++) {
    $LogText = if (Test-Path $Log) { Get-Content -Raw $Log -ErrorAction SilentlyContinue } else { '' }
    if ($LogText -and $LogText.Contains("child-launched")) {
      $Ready = $true
      break
    }
    if ($Server.HasExited) { throw "Named Pipe fixture exited early; see $Log and $ErrorLog" }
    Start-Sleep -Milliseconds 25
  }
  if (-not $Ready) { throw "Named Pipe fixture startup timed out; see $Log and $ErrorLog" }

  # The broker owns the only dashboard process and waits on its process handle.
  if (-not $Server.WaitForExit(45000)) { throw 'Authenticated broker/client did not exit within 45 seconds' }
  if ($Server.ExitCode -ne 0) { throw "Authenticated broker exited with $($Server.ExitCode)" }
  $Output = @(Get-Content -LiteralPath $Log | Where-Object {
    $_ -like 'OzmaOS Core Dashboard*' -or $_ -like 'status: *' -or
    $_ -like 'dashboard.process: *' -or
    $_ -like 'settings-retry: *' -or $_ -like 'dashboard.view: *' -or
    $_ -like 'log-drop-report: *' -or $_ -like 'typed-denial: *' -or
    $_ -like 'session-revocation-probe: *'
  })
  if ($Output.Count -ne 8 -or $Output[0] -ne 'OzmaOS Core Dashboard (development terminal client)') {
    throw "Unexpected dashboard output: $($Output -join ' | ')"
  }
  $Status = $Output[1].Substring('status: '.Length) | ConvertFrom-Json
  $Workload = $Output[2].Substring('dashboard.process: '.Length) | ConvertFrom-Json
  $WorkloadFields = @($Workload.PSObject.Properties.Name)
  $Receipt = $Output[3].Substring('settings-retry: '.Length) | ConvertFrom-Json
  $Setting = $Output[4].Substring('dashboard.view: '.Length) | ConvertFrom-Json
  if ($Status.profile -ne 'org.ozma.indicators/1' -or
      $Status.generation -ne 4 -or $Status.sequence -ne 9 -or
      -not $Status.flags.online -or $Status.flags.muted -or -not $Status.flags.charging) {
    throw "Unexpected status response: $($Output[1])"
  }
  if ($Workload.desired.id -ne 'dashboard-self' -or
      $Workload.desired.backend -ne 'native_process' -or
      $Workload.desired.phase -ne 'running' -or
      $Workload.desired.artifact_digest -ne $DashboardSha256 -or
      $Workload.observed.phase -ne 'running' -or
      $Workload.observed.applied_revision -ne 1 -or
      $WorkloadFields -contains 'pid' -or $WorkloadFields -contains 'path' -or
      $WorkloadFields -contains 'command') {
    throw "Unexpected server-owned process observation: $($Output[2])"
  }
  if ($Setting.revision -ne 1 -or $Setting.value.density -ne 'compact') {
    throw "Unexpected dashboard setting: $($Output[4])"
  }
  if ($Receipt.revision -ne 1 -or $Receipt.request_id -notmatch '^[0-9a-f]{64}$') {
    throw "Unexpected settings receipt: $($Output[3])"
  }
  if ($Output[5] -ne 'log-drop-report: accepted=324 dropped=376 quota=1024' -or
      $Output[6] -ne 'typed-denial: denied' -or
      $Output[7] -ne 'session-revocation-probe: unavailable-without-payload') {
    throw "Unexpected bounded log or typed denial result: $($Output -join ' | ')"
  }

  $BrokerLog = Get-Content -LiteralPath $Log -Raw
  $ChildPidMatch = [regex]::Match($BrokerLog, 'child-launched pid=(\d+)')
  if (-not $ChildPidMatch.Success) { throw 'Broker did not report its child PID' }
  $ProbePidMatch = [regex]::Match($BrokerLog, 'session-revocation-probe-launched pid=(\d+)')
  if (-not $ProbePidMatch.Success) { throw 'Broker did not report its revocation probe PID' }
  $ChildPid = [int]$ChildPidMatch.Groups[1].Value
  $ProbePid = [int]$ProbePidMatch.Groups[1].Value
  if ($ProbePid -eq $ChildPid -or
      -not $BrokerLog.Contains("app-session-revoked child-exited pid=$ChildPid") -or
      -not $BrokerLog.Contains("session-revocation-denied child_exited=true peer_pid=$ProbePid bound_child_pid=$ChildPid")) {
    throw 'Broker did not deny the post-exit pipe reconnect from the distinct probe process'
  }
  $ReportObject = [ordered]@{
    report_version = 3
    evidence_level = 'native-host-tested'
    result = 'passed'
    transport = 'windows-named-pipe'
    operations = @(30, 3, 5, 6, 20, 22)
    host = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    child_process_id = $ChildPid
    authority = 'development-only process-bound app context using child PID plus token user SID; server-owned app identity and grants'
    app_id = 'org.ozma.core-dashboard-cli'
    app_claims_from_request_used_for_authorization = $false
    capability_negotiation = [ordered]@{
      required = @('org.ozma.status.read', 'org.ozma.app.settings.private')
      optional_available = @('org.ozma.log.append', 'org.ozma.workload.get')
      optional_unavailable = @('org.ozma.log.read')
      missing_required_denied_before_launch = $true
      manifest_sha256 = Get-Sha256Hex $Manifest
      max_log_bytes = 1024
      max_setting_value_bytes = 4096
    }
    settings = [ordered]@{
      result = 'commit-reopen-and-exact-lost-reply-retry-passed'
      revision = [int]$Receipt.revision
      request_id = [string]$Receipt.request_id
      namespace = 'org.ozma.core-dashboard-cli.private'
      namespace_from_request = $false
      backend = 'development file record using Win32 CreateFileW, WriteFile, FlushFileBuffers, close and reopen'
      crash_model = 'reply loss and same-process backend close/reopen; broker restart and power loss not tested'
      state_sha256 = Get-Sha256Hex $SettingsFile
    }
    bounded_log = [ordered]@{
      result = 'passed'
      backend = 'server-owned in-memory per-app quota fixture over operation 20'
      quota_bytes = 1024
      first_append_accepted_bytes = 700
      second_append_accepted_bytes = 324
      second_append_dropped_bytes = 376
    }
    typed_denial = [ordered]@{
      operation = 22
      result = 'denied'
      reason = 'org.ozma.log.read was declared optional but unavailable under host policy'
    }
    child_exit_revocation = [ordered]@{
      result = 'passed'
      original_child_exited_before_probe = $true
      child_process_id = $ChildPid
      probe_process_id = $ProbePid
      probe_peer_pid_matched_session = $false
      server_denied_reconnect_after_child_exit = $true
      client_result = 'unavailable-without-payload'
      process_authority = 'the held process handle signalled before the probe; app-session process lifetime ended'
    }
    process_storage_capability = [ordered]@{
      process_observation = [ordered]@{
        status = 'limited'
        operation = 3
        capability = 'org.ozma.workload.get'
        workload_id = 'dashboard-self'
        enforcement = 'observed_only'
        backend = 'server-owned child process handle and WaitForSingleObject'
        artifact_sha256 = $DashboardSha256
      }
      storage = [ordered]@{ status = 'unsupported'; adapter = 'none' }
      arbitrary_commands_accepted = $false
      arbitrary_paths_accepted = $false
      reason = 'Only read-only observation of the one broker-launched process is exposed. Workload mutation, process-tree containment, and general storage are unsupported; requests accept no command or path.'
    }
    completed_contract_cases = @(
      'server-launches-client', 'client-PID-bound-to-child', 'client-token-SID-matches-child',
      'required-capabilities-granted-by-host', 'missing-required-capability-denied-before-launch',
      'available-and-unavailable-optional-capabilities-reported', 'status_read',
      'server-owned-read-only-process-observation',
      'settings-commit-reopen', 'lost-reply-receipt-lookup-and-exact-retry',
      'bounded-log-quota-and-drop-report', 'typed-denial', 'child-exit-session-revocation'
    )
    open_contract_cases = @('host-process-restart-settings-recovery', 'host-restart-instance-continuity-policy', 'host-restart-different-instance-receipt-denial', 'power-loss-durability', 'process-tree-containment-and-mutation', 'general-storage-capability-adapter', 'compact-binding-packet-schedule')
    native_windows_qualification = $false
    production_authority_claim = $false
    app_sha256 = Get-Sha256Hex $Dashboard
    provider_dll_sha256 = Get-Sha256Hex (Join-Path $Out 'ozmaos_sdk_abi.dll')
    fixture_sha256 = Get-Sha256Hex $AuthenticatedBroker
    fixture_source_sha256 = Get-Sha256Hex (Join-Path $PSScriptRoot 'tests\authenticated_dashboard_pipe.c')
    dashboard_source_sha256 = Get-Sha256Hex (Join-Path $PSScriptRoot 'dashboard.c')
    runner_source_sha256 = Get-Sha256Hex $PSCommandPath
  }
  $ReportDirectory = Split-Path -Parent $Report
  if ($ReportDirectory) { New-Item -ItemType Directory -Force -Path $ReportDirectory | Out-Null }
  $ReportObject | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Report -Encoding utf8
  Write-Output ($Output -join "`n")
  Write-Output 'core-dashboard-cli native Windows Named Pipe fixture=passed'
  Write-Output "report=$Report"
}
catch {
  $PreserveDiagnostics = $true
  $ReportDirectory = Split-Path -Parent $Report
  if ($ReportDirectory) { New-Item -ItemType Directory -Force -Path $ReportDirectory | Out-Null }
  $CapturedOutput = if (Test-Path $Log) { Get-Content -LiteralPath $Log -Raw -ErrorAction SilentlyContinue } else { '' }
  $CapturedErrors = if (Test-Path $ErrorLog) { Get-Content -LiteralPath $ErrorLog -Raw -ErrorAction SilentlyContinue } else { '' }
  $FailureReport = [ordered]@{
    report_version = 3
    evidence_level = 'native-host-tested'
    result = 'failed'
    transport = 'windows-named-pipe'
    host = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    failure_reason = $_.Exception.Message
    broker_stdout = $CapturedOutput
    broker_stderr = $CapturedErrors
    completed_contract_cases = @()
    open_contract_cases = @('required-and-optional-capability-negotiation', 'settings-commit-reopen', 'lost-reply-receipt-lookup-and-exact-retry', 'bounded-log-drop-report', 'typed-denial', 'process-and-storage-capabilities', 'compact-binding-packet-schedule')
    native_windows_qualification = $false
    production_authority_claim = $false
    fixture_source_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot 'tests\authenticated_dashboard_pipe.c')).Hash.ToLowerInvariant()
    runner_source_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $PSCommandPath).Hash.ToLowerInvariant()
  }
  $FailureReport | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Report -Encoding utf8
  throw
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
  if (-not $PreserveDiagnostics) {
    Remove-Item -Force -ErrorAction SilentlyContinue $Log
    Remove-Item -Force -ErrorAction SilentlyContinue $ErrorLog
  }
  Remove-Item -Force -ErrorAction SilentlyContinue $InvalidManifest
  Remove-Item -Force -ErrorAction SilentlyContinue $SettingsFile
}
