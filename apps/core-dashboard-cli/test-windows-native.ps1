$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Out = Join-Path $Root 'target\core-dashboard-cli\windows-msvc'
$Dashboard = Join-Path $Out 'ozma-dashboard.exe'
$AuthenticatedBroker = Join-Path $Out 'authenticated-dashboard-pipe.exe'
$Manifest = Join-Path $env:TEMP "ozmaos-dashboard-runtime-manifest-$([guid]::NewGuid().ToString('N')).json"
$CompatibilityReport = Join-Path $env:TEMP "ozmaos-dashboard-compatibility-$([guid]::NewGuid().ToString('N')).json"
$InvalidManifest = Join-Path $env:TEMP "ozmaos-dashboard-invalid-manifest-$([guid]::NewGuid().ToString('N')).json"
$OmittedManifest = Join-Path $env:TEMP "ozmaos-dashboard-omitted-optional-$([guid]::NewGuid().ToString('N')).json"
$OmittedCompatibility = Join-Path $env:TEMP "ozmaos-dashboard-omitted-optional-report-$([guid]::NewGuid().ToString('N')).json"
$IncompatibleManifestReport = Join-Path $env:TEMP "ozmaos-dashboard-incompatible-manifest-$([guid]::NewGuid().ToString('N')).json"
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
if (-not $env:OZMA_SDK_ROOT) {
  throw 'OZMA_SDK_ROOT must point to the exact pinned ozma-sdk checkout for manifest validation'
}
& python scripts/dashboard_portable_manifest.py `
  --sdk-root $env:OZMA_SDK_ROOT `
  --runtime-output $Manifest `
  --report-output $CompatibilityReport `
  --target-artifact "x86_64-windows-gnu=$(Join-Path $Root 'target\dashboard-windows-gnu\ozma-dashboard.exe')" `
  --target-artifact "x86_64-windows-msvc=$Dashboard"
if ($LASTEXITCODE -ne 0) { throw 'Pinned public Dashboard manifest validation failed' }
$Compatibility = Get-Content -Raw -LiteralPath $CompatibilityReport | ConvertFrom-Json
& python scripts/probe_dashboard_manifest_rejections.py `
  --sdk-root $env:OZMA_SDK_ROOT `
  --report-output $IncompatibleManifestReport
if ($LASTEXITCODE -ne 0) { throw 'Pinned SDK did not reject incompatible Dashboard manifest variants' }
$IncompatibleManifestEvidence = Get-Content -Raw -LiteralPath $IncompatibleManifestReport | ConvertFrom-Json
& python scripts/dashboard_portable_manifest.py `
  --sdk-root $env:OZMA_SDK_ROOT `
  --runtime-output $OmittedManifest `
  --report-output $OmittedCompatibility `
  --omit-optional-capability org.ozma.app.logging.write
if ($LASTEXITCODE -ne 0) { throw 'Optional capability omission manifest generation failed' }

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
$OmissionPipe = "\\.\pipe\ozmaos-dashboard-optional-omission-$([guid]::NewGuid().ToString('N'))"
$OmissionOutput = @(& $AuthenticatedBroker $OmissionPipe $Dashboard $OmittedManifest $SettingsFile $DashboardSha256 '--optional-omission' 2>&1)
if ($LASTEXITCODE -ne 0 -or
    -not (($OmissionOutput -join "`n").Contains('host_capability=org.ozma.log.append mapped=false result=denied-before-launch'))) {
  throw "Optional omission probe failed (exit=$LASTEXITCODE; output=$($OmissionOutput -join ' | '))"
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

  # Receipt scope is the broker instance: a new process must reject the same
  # request ID after the first broker committed it and dropped its reply.
  $RestartSettings = Join-Path $env:TEMP "ozmaos-restart-settings-$([guid]::NewGuid().ToString('N')).txt"
  $RestartPipeA = "\\.\pipe\ozmaos-restart-a-$([guid]::NewGuid().ToString('N'))"
  $RestartPipeB = "\\.\pipe\ozmaos-restart-b-$([guid]::NewGuid().ToString('N'))"
  $RestartLogA = Join-Path $env:TEMP "ozmaos-restart-a-$([guid]::NewGuid().ToString('N')).log"
  $RestartLogB = Join-Path $env:TEMP "ozmaos-restart-b-$([guid]::NewGuid().ToString('N')).log"
  $RestartErrA = "$RestartLogA.err"
  $RestartErrB = "$RestartLogB.err"
  $BrokerA = Start-Process -FilePath $AuthenticatedBroker -ArgumentList @(
    $RestartPipeA, "`"$Dashboard`"", "`"$Manifest`"", "`"$RestartSettings`"", $DashboardSha256,
    '--settings-lost-reply') -PassThru -NoNewWindow `
    -RedirectStandardOutput $RestartLogA -RedirectStandardError $RestartErrA
  if (-not $BrokerA.WaitForExit(15000) -or $BrokerA.ExitCode -ne 0) {
    throw 'First receipt-scope broker failed to commit and drop its reply'
  }
  $BrokerB = Start-Process -FilePath $AuthenticatedBroker -ArgumentList @(
    $RestartPipeB, "`"$Dashboard`"", "`"$Manifest`"", "`"$RestartSettings`"", $DashboardSha256,
    '--settings-cross-instance-replay') -PassThru -NoNewWindow `
    -RedirectStandardOutput $RestartLogB -RedirectStandardError $RestartErrB
  if (-not $BrokerB.WaitForExit(15000) -or $BrokerB.ExitCode -ne 0) {
    throw 'Second receipt-scope broker failed to deny the cross-instance replay'
  }
  $RestartA = Get-Content -LiteralPath $RestartLogA -Raw
  $RestartB = Get-Content -LiteralPath $RestartLogB -Raw
  $RestartChildA = [regex]::Match($RestartA, 'child-launched pid=(\d+)')
  $RestartChildB = [regex]::Match($RestartB, 'child-launched pid=(\d+)')
  $InstanceMatchA = [regex]::Match($RestartA, 'broker-instance-id=([0-9a-f]{64})')
  $InstanceMatchB = [regex]::Match($RestartB, 'broker-instance-id=([0-9a-f]{64})')
  $RequestA = [regex]::Match($RestartA, 'commit-lost-reply result=committed request_id=([0-9a-f]{64})')
  $RequestB = [regex]::Match($RestartB, 'cross-instance-receipt-denied request_id=([0-9a-f]{64})')
  if (-not $InstanceMatchA.Success -or -not $InstanceMatchB.Success -or
      $InstanceMatchA.Groups[1].Value -eq $InstanceMatchB.Groups[1].Value -or
      -not $RestartChildA.Success -or -not $RestartChildB.Success -or
      $BrokerA.Id -eq $BrokerB.Id -or
      $RestartChildA.Groups[1].Value -eq $RestartChildB.Groups[1].Value -or
      -not $RequestA.Success -or -not $RequestB.Success -or
      $RequestA.Groups[1].Value -ne $RequestB.Groups[1].Value -or
      -not $RestartA.Contains('settings-lost-reply-probe: unavailable-without-receipt') -or
      -not $RestartB.Contains('settings-cross-instance-probe: denied-without-receipt')) {
    throw 'Cross-instance receipt denial evidence did not bind distinct instances and the same request'
  }

  $ContinuitySettings = Join-Path $env:TEMP "ozmaos-continuity-settings-$([guid]::NewGuid().ToString('N')).txt"
  $ContinuityPipeA = "\\.\pipe\ozmaos-continuity-a-$([guid]::NewGuid().ToString('N'))"
  $ContinuityPipeB = "\\.\pipe\ozmaos-continuity-b-$([guid]::NewGuid().ToString('N'))"
  $ContinuityLogA = Join-Path $env:TEMP "ozmaos-continuity-a-$([guid]::NewGuid().ToString('N')).log"
  $ContinuityLogB = Join-Path $env:TEMP "ozmaos-continuity-b-$([guid]::NewGuid().ToString('N')).log"
  $ContinuityBrokerA = Start-Process -FilePath $AuthenticatedBroker -ArgumentList @(
    $ContinuityPipeA, "`"$Dashboard`"", "`"$Manifest`"", "`"$ContinuitySettings`"", $DashboardSha256,
    '--settings-lost-reply-authorized-continuity') -PassThru -NoNewWindow `
    -RedirectStandardOutput $ContinuityLogA -RedirectStandardError "$ContinuityLogA.err"
  if (-not $ContinuityBrokerA.WaitForExit(15000) -or $ContinuityBrokerA.ExitCode -ne 0) {
    throw 'Continuity seed broker failed to commit and persist the authorized binding'
  }
  $ContinuityBrokerB = Start-Process -FilePath $AuthenticatedBroker -ArgumentList @(
    $ContinuityPipeB, "`"$Dashboard`"", "`"$Manifest`"", "`"$ContinuitySettings`"", $DashboardSha256,
    '--settings-same-instance-replay') -PassThru -NoNewWindow `
    -RedirectStandardOutput $ContinuityLogB -RedirectStandardError "$ContinuityLogB.err"
  if (-not $ContinuityBrokerB.WaitForExit(15000) -or $ContinuityBrokerB.ExitCode -ne 0) {
    throw 'Continuity recovery broker failed to replay the committed receipt'
  }
  $ContinuityA = Get-Content -LiteralPath $ContinuityLogA -Raw
  $ContinuityB = Get-Content -LiteralPath $ContinuityLogB -Raw
  $ContinuityAppInstanceA = [regex]::Match($ContinuityA, 'broker-instance-id=([0-9a-f]{64})')
  $ContinuityAppInstanceB = [regex]::Match($ContinuityB, 'broker-instance-id=([0-9a-f]{64})')
  $ContinuityBrokerInstanceA = [regex]::Match($ContinuityA, 'broker-process-instance-id=([0-9a-f]{64})')
  $ContinuityBrokerInstanceB = [regex]::Match($ContinuityB, 'broker-process-instance-id=([0-9a-f]{64})')
  $ContinuityChildA = [regex]::Match($ContinuityA, 'child-launched pid=(\d+)')
  $ContinuityChildB = [regex]::Match($ContinuityB, 'child-launched pid=(\d+)')
  $ContinuityRequestA = [regex]::Match($ContinuityA, 'commit-lost-reply result=committed request_id=([0-9a-f]{64})')
  $ContinuityRequestB = [regex]::Match($ContinuityB, 'receipt-replay result=replied request_id=([0-9a-f]{64})')
  if (-not $ContinuityAppInstanceA.Success -or -not $ContinuityAppInstanceB.Success -or
      $ContinuityAppInstanceA.Groups[1].Value -ne $ContinuityAppInstanceB.Groups[1].Value -or
      -not $ContinuityBrokerInstanceA.Success -or -not $ContinuityBrokerInstanceB.Success -or
      $ContinuityBrokerInstanceA.Groups[1].Value -eq $ContinuityBrokerInstanceB.Groups[1].Value -or
      -not $ContinuityChildA.Success -or -not $ContinuityChildB.Success -or
      $ContinuityChildA.Groups[1].Value -eq $ContinuityChildB.Groups[1].Value -or
      $ContinuityBrokerA.Id -eq $ContinuityBrokerB.Id -or
      -not $ContinuityRequestA.Success -or -not $ContinuityRequestB.Success -or
      $ContinuityRequestA.Groups[1].Value -ne $ContinuityRequestB.Groups[1].Value -or
      -not $ContinuityA.Contains('broker-continuity-policy=authorized-and-persisted') -or
      -not $ContinuityB.Contains('broker-continuity-policy=recovered-from-host-record') -or
      -not $ContinuityA.Contains('settings-lost-reply-probe: unavailable-without-receipt') -or
      -not $ContinuityB.Contains('settings-continuity-probe: exact-receipt-replayed')) {
    throw 'Same-instance receipt continuity did not replay one request under a durable authorized binding'
  }
  $ReportObject = [ordered]@{
    report_version = 4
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
      required = @('org.ozma.app.settings.private', 'org.ozma.fs.read', 'org.ozma.status.read')
      optional_available = @('org.ozma.log.append', 'org.ozma.workload.get')
      optional_unavailable = @('org.ozma.log.read')
      missing_required_denied_before_launch = $true
      manifest_sha256 = Get-Sha256Hex $Manifest
      portable_manifest_sha256 = $Compatibility.manifest_sha256
      deployment_envelope_sha256 = $Compatibility.deployment_envelope_sha256
      package_digest = $Compatibility.package_digest
      package_digest_scheme = $Compatibility.package_digest_scheme
      package_digest_source_files = $Compatibility.package_digest_source_files
      sdk_abi_input_sha256 = $Compatibility.sdk_abi_input_sha256
      target_artifact_hashes = $Compatibility.target_artifact_hashes
      target_contracts = $Compatibility.target_contracts
      max_log_bytes = 1024
      max_setting_value_bytes = 4096
    }
    optional_capability_omission = [ordered]@{
      source_capability = 'org.ozma.app.logging.write'
      host_capability = 'org.ozma.log.append'
      mapping_present = $false
      result = 'denied-before-launch'
    }
    incompatible_manifest_denials = $IncompatibleManifestEvidence
    settings = [ordered]@{
      result = 'commit-reopen-and-exact-lost-reply-retry-passed'
      revision = [int]$Receipt.revision
      request_id = [string]$Receipt.request_id
      namespace = 'org.ozma.core-dashboard-cli.private'
      namespace_from_request = $false
      backend = 'development file record using Win32 CreateFileW, WriteFile, FlushFileBuffers, close and reopen'
      crash_model = 'fixture broker restart tests exact receipt replay only when host-recorded continuity authorization matches the persisted app instance; general host recovery and power loss remain untested'
      state_sha256 = Get-Sha256Hex $SettingsFile
    }
    host_restart_instance_denial = [ordered]@{
      result = 'different-instance-receipt-denial-after-host-restart'
      scope = 'development fixture broker-issued instance ID stored with the shared flat-file receipt'
      first_instance_id = $InstanceMatchA.Groups[1].Value
      second_instance_id = $InstanceMatchB.Groups[1].Value
      first_child_process_id = [int]$RestartChildA.Groups[1].Value
      second_child_process_id = [int]$RestartChildB.Groups[1].Value
      first_broker_process_id = [int]$BrokerA.Id
      second_broker_process_id = [int]$BrokerB.Id
      first_request_id = $RequestA.Groups[1].Value
      second_request_id = $RequestB.Groups[1].Value
      first_result = 'committed-reply-lost'
      second_result = 'denied-without-receipt'
    }
    host_restart_instance_replay = [ordered]@{
      result = 'same-instance-receipt-replay-after-host-restart'
      scope = 'development fixture continuity authorization persisted with the shared flat-file receipt'
      instance_id = $ContinuityAppInstanceA.Groups[1].Value
      first_broker_process_instance_id = $ContinuityBrokerInstanceA.Groups[1].Value
      second_broker_process_instance_id = $ContinuityBrokerInstanceB.Groups[1].Value
      first_broker_process_id = [int]$ContinuityBrokerA.Id
      second_broker_process_id = [int]$ContinuityBrokerB.Id
      first_child_process_id = [int]$ContinuityChildA.Groups[1].Value
      second_child_process_id = [int]$ContinuityChildB.Groups[1].Value
      first_request_id = $ContinuityRequestA.Groups[1].Value
      second_request_id = $ContinuityRequestB.Groups[1].Value
      state_sha256 = Get-Sha256Hex $ContinuitySettings
      first_result = 'committed-reply-lost'
      second_result = 'exact-receipt-replayed'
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
      'incompatible-schema-and-sdk-contract-denied-by-pinned-sdk',
      'server-owned-read-only-process-observation',
      'settings-commit-reopen', 'lost-reply-receipt-lookup-and-exact-retry',
      'bounded-log-quota-and-drop-report', 'typed-denial', 'child-exit-session-revocation',
      'different-instance-receipt-denial-after-host-restart',
      'same-instance-receipt-replay-after-host-restart'
    )
    open_contract_cases = @('host-process-restart-settings-recovery', 'host-restart-instance-continuity-policy', 'power-loss-durability', 'process-tree-containment-and-mutation', 'general-storage-capability-adapter', 'compact-binding-packet-schedule')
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
  $ReportObject | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $Report -Encoding utf8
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
    report_version = 4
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
  $FailureReport | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $Report -Encoding utf8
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
  Remove-Item -Force -ErrorAction SilentlyContinue $Manifest
  Remove-Item -Force -ErrorAction SilentlyContinue $CompatibilityReport
}
