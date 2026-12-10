$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Target = 'x86_64-pc-windows-msvc'
$Out = Join-Path $Root 'target\core-dashboard-cli\windows-msvc'
$CargoTarget = Join-Path $Root "target\$Target\release"

Set-Location $Root
cargo build --release -p ozmaos-sdk-c-abi --target $Target
if ($LASTEXITCODE -ne 0) { throw 'Windows C ABI build failed' }

$Dll = Join-Path $CargoTarget 'ozmaos_sdk_abi.dll'
$ImportLibrary = Join-Path $CargoTarget 'ozmaos_sdk_abi.dll.lib'
if (-not (Test-Path $Dll)) { throw "Missing C ABI DLL: $Dll" }
if (-not (Test-Path $ImportLibrary)) { throw "Missing C ABI import library: $ImportLibrary" }

New-Item -ItemType Directory -Force -Path $Out | Out-Null
Copy-Item -Force $Dll (Join-Path $Out 'ozmaos_sdk_abi.dll')
$Dashboard = Join-Path $Out 'ozma-dashboard.exe'
$FakeBroker = Join-Path $Out 'fake-dashboard-pipe.exe'
$AuthenticatedBroker = Join-Path $Out 'authenticated-dashboard-pipe.exe'
$DashboardObject = Join-Path $Out 'dashboard.obj'
$FakeBrokerObject = Join-Path $Out 'fake-dashboard-pipe.obj'
$AuthenticatedBrokerObject = Join-Path $Out 'authenticated-dashboard-pipe.obj'
$Include = Join-Path $Root 'sdk\c-abi\include'

cl.exe /nologo /std:c11 /W4 /WX `
  "/I$Include" `
  (Join-Path $Root 'apps\core-dashboard-cli\dashboard.c') `
  $ImportLibrary "/Fo$DashboardObject" "/Fe:$Dashboard"
if ($LASTEXITCODE -ne 0) { throw 'Windows dashboard C build failed' }

cl.exe /nologo /std:c11 /W4 /WX `
  (Join-Path $Root 'apps\core-dashboard-cli\tests\fake_dashboard_pipe.c') `
  "/Fo$FakeBrokerObject" "/Fe:$FakeBroker"
if ($LASTEXITCODE -ne 0) { throw 'Windows Named Pipe fixture build failed' }

cl.exe /nologo /std:c11 /W4 /WX `
  (Join-Path $Root 'apps\core-dashboard-cli\tests\authenticated_dashboard_pipe.c') `
  Advapi32.lib `
  "/Fo$AuthenticatedBrokerObject" "/Fe:$AuthenticatedBroker"
if ($LASTEXITCODE -ne 0) { throw 'Authenticated development broker build failed' }

Write-Output "built $Dashboard"
