param()

$ErrorActionPreference = 'Stop'
$InformationPreference = 'Continue'

function Write-ProcessOutput([string]$Path, [string]$Label) {
    if (Test-Path -LiteralPath $Path) {
        Write-Host "--- $Label ---"
        Get-Content -LiteralPath $Path
    }
}

function New-RestrictedAcl(
    [bool]$IsDirectory,
    [System.Security.Principal.SecurityIdentifier]$TestUserSid,
    [bool]$WritableForTestUser
) {
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $administratorsSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $inheritance = if ($IsDirectory) {
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        [System.Security.AccessControl.InheritanceFlags]::None
    }
    $acl = if ($IsDirectory) {
        [System.Security.AccessControl.DirectorySecurity]::new()
    } else {
        [System.Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($systemSid)
    foreach ($identity in @($systemSid, $administratorsSid)) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $identity,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    $testRights = if ($WritableForTestUser) {
        [System.Security.AccessControl.FileSystemRights]::Modify
    } else {
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
    }
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $TestUserSid,
        $testRights,
        $inheritance,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    ))
    return $acl
}

$workspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$runnerTemp = $env:RUNNER_TEMP
if ([string]::IsNullOrWhiteSpace($runnerTemp) -or !(Test-Path -LiteralPath $runnerTemp -PathType Container)) {
    throw 'RUNNER_TEMP must name an existing directory on the Windows runner.'
}

$suffix = [Guid]::NewGuid().ToString('N').Substring(0, 12)
$userName = "OzTest_$suffix"
$passwordText = "Ozm!$([Guid]::NewGuid().ToString('N'))a9Z#"
$password = ConvertTo-SecureString -String $passwordText -AsPlainText -Force
$credential = $null
$userSid = $null
$accountCreated = $false
$process = $null
$protectedParent = $env:ProgramFiles
if ([string]::IsNullOrWhiteSpace($protectedParent) -or !(Test-Path -LiteralPath $protectedParent -PathType Container)) {
    throw 'ProgramFiles must name an existing protected directory on the Windows runner.'
}
$accountRoot = Join-Path $protectedParent "OzmaOSWindowsHost-$suffix"
$binaryRoot = Join-Path $accountRoot 'bin'
$unsafeBinaryRoot = Join-Path $accountRoot 'unsafe-bin'
$reparseBinaryRoot = Join-Path $accountRoot 'junction-bin'
$workRoot = Join-Path $accountRoot 'work'
$rootRenamed = "$accountRoot.renamed"
$rootWriteProbe = Join-Path $accountRoot 'write-probe.txt'
$stdoutPath = Join-Path $runnerTemp "ozmaos-windows-host-$suffix.stdout.log"
$stderrPath = Join-Path $runnerTemp "ozmaos-windows-host-$suffix.stderr.log"
$scriptExitCode = 0

try {
    Push-Location $workspace
    try {
        Write-Host 'Building the ozmaos-windows-host native test harness.'
        $cargoOutput = @(& cargo test -p ozmaos-windows-host --no-run --message-format=json 2>&1)
        $cargoExitCode = $LASTEXITCODE
        $testBinary = $null
        $cargoDiagnostics = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $cargoOutput) {
            $line = [string]$item
            if (!$line.TrimStart().StartsWith('{')) {
                Write-Host $line
                continue
            }
            try {
                $message = $line | ConvertFrom-Json -ErrorAction Stop
            } catch {
                Write-Host $line
                continue
            }
            if (
                $message.reason -eq 'compiler-message' -and
                ![string]::IsNullOrWhiteSpace($message.message.rendered)
            ) {
                $cargoDiagnostics.Add([string]$message.message.rendered)
            }
            if (
                $message.reason -eq 'compiler-artifact' -and
                $message.target.name -eq 'ozmaos_windows_host' -and
                $message.target.test -eq $true -and
                $message.profile.test -eq $true -and
                ![string]::IsNullOrWhiteSpace($message.executable)
            ) {
                $testBinary = $message.executable
            }
        }
        if ($cargoExitCode -ne 0) {
            foreach ($diagnostic in $cargoDiagnostics) {
                Write-Host $diagnostic
            }
            throw "cargo test --no-run failed with exit code $cargoExitCode."
        }
        if ([string]::IsNullOrWhiteSpace($testBinary) -or !(Test-Path -LiteralPath $testBinary -PathType Leaf)) {
            throw 'Cargo did not report the ozmaos-windows-host test harness executable.'
        }
        Write-Host "Selected exact test harness: $testBinary"

        $passwordText = $null
        New-LocalUser -Name $userName -Password $password -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
        $accountCreated = $true
        $user = Get-LocalUser -Name $userName
        $userSid = [System.Security.Principal.SecurityIdentifier]::new($user.SID.Value)
        $usersGroup = Get-LocalGroup -SID ([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
        $administratorsGroup = Get-LocalGroup -SID ([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        $userMembers = @(Get-LocalGroupMember -Group $usersGroup.Name -ErrorAction Stop)
        if ($userMembers.SID.Value -notcontains $userSid.Value) {
            Add-LocalGroupMember -Group $usersGroup.Name -Member $user -ErrorAction Stop
        }
        $administratorMembers = @(Get-LocalGroupMember -Group $administratorsGroup.Name -ErrorAction Stop)
        if ($administratorMembers.SID.Value -contains $userSid.Value) {
            throw 'Temporary test account unexpectedly belongs to the local Administrators group.'
        }

        New-Item -ItemType Directory -Path $accountRoot -Force | Out-Null
        Set-Acl -LiteralPath $accountRoot -AclObject (New-RestrictedAcl $true $userSid $false)
        New-Item -ItemType Directory -Path $binaryRoot, $unsafeBinaryRoot, $workRoot -Force | Out-Null
        $junctionOutput = @(& $env:ComSpec /d /c "mklink /J `"$reparseBinaryRoot`" `"$binaryRoot`"" 2>&1)
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $reparseBinaryRoot -PathType Container)) {
            throw "Failed to create the native launch-root junction fixture: $($junctionOutput -join ' ')"
        }
        $junctionItem = Get-Item -LiteralPath $reparseBinaryRoot -Force
        if (($junctionItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
            throw 'The native launch-root junction fixture is not marked as a reparse point.'
        }
        Set-Acl -LiteralPath $binaryRoot -AclObject (New-RestrictedAcl $true $userSid $false)
        Set-Acl -LiteralPath $unsafeBinaryRoot -AclObject (New-RestrictedAcl $true $userSid $true)
        Set-Acl -LiteralPath $workRoot -AclObject (New-RestrictedAcl $true $userSid $true)
        $isolatedBinary = Join-Path $binaryRoot (Split-Path -Leaf $testBinary)
        Copy-Item -LiteralPath $testBinary -Destination $isolatedBinary
        Set-Acl -LiteralPath $isolatedBinary -AclObject (New-RestrictedAcl $false $userSid $false)
        $sourcePingImage = Join-Path $env:SystemRoot 'System32\ping.exe'
        if (!(Test-Path -LiteralPath $sourcePingImage -PathType Leaf)) {
            throw 'The native Windows ping.exe test fixture is unavailable.'
        }
        $isolatedPingImage = Join-Path $binaryRoot 'ping.exe'
        Copy-Item -LiteralPath $sourcePingImage -Destination $isolatedPingImage
        Set-Acl -LiteralPath $isolatedPingImage -AclObject (New-RestrictedAcl $false $userSid $false)

        $credential = [System.Management.Automation.PSCredential]::new(
            "$env:COMPUTERNAME\$userName",
            $password
        )
        $wrapperPath = Join-Path $workRoot 'run-test-harness.ps1'
        @'
param(
    [Parameter(Mandatory = $true)][string]$TestBinary,
    [Parameter(Mandatory = $true)][string]$ExpectedUserSid,
    [Parameter(Mandatory = $true)][string]$LaunchRoot,
    [Parameter(Mandatory = $true)][string]$UnsafeLaunchRoot,
    [Parameter(Mandatory = $true)][string]$ReparseLaunchRoot,
    [Parameter(Mandatory = $true)][string]$ProtectedRoot,
    [Parameter(Mandatory = $true)][string]$WriteProbe
)
$ErrorActionPreference = 'Stop'
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
$administratorsSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
Write-Output "Windows test process identity: $($identity.Name) ($($identity.User.Value))"
& whoami.exe /groups
if ($identity.User.Value -ne $ExpectedUserSid) {
    Write-Error "Test process SID does not match the temporary standard account."
    exit 91
}
if ($principal.IsInRole($administratorsSid)) {
    Write-Error "Test process token belongs to the local Administrators group."
    exit 92
}
$createProbe = $WriteProbe
try {
    [System.IO.File]::WriteAllText($createProbe, 'must not be writable')
} catch [System.UnauthorizedAccessException] {
    Write-Output 'Verified: the temporary test identity cannot create files in the protected test root.'
} catch [System.IO.IOException] {
    Write-Error "The protected test-root write probe failed unexpectedly: $_"
    exit 94
}
if (Test-Path -LiteralPath $createProbe) {
    Write-Error 'The temporary test identity can create files in the protected test root.'
    exit 93
}
try {
    [System.IO.Directory]::Move($ProtectedRoot, "$ProtectedRoot.renamed")
} catch [System.UnauthorizedAccessException] {
    Write-Output 'Verified: the temporary test identity cannot rename the protected test root.'
} catch [System.IO.IOException] {
    if (($_.Exception.HResult -band 0xFFFF) -eq 5) {
        Write-Output 'Verified: the temporary test identity cannot rename the protected test root.'
    } else {
        Write-Error "The protected test-root rename probe failed unexpectedly: $_"
        exit 96
    }
}
if (Test-Path -LiteralPath "$ProtectedRoot.renamed") {
    try {
        [System.IO.Directory]::Move("$ProtectedRoot.renamed", $ProtectedRoot)
    } catch {
        Write-Error "The protected-root rename probe succeeded and rollback failed: $_"
        exit 97
    }
    Write-Error 'The temporary test identity can rename entries in RUNNER_TEMP.'
    exit 95
}
$profileRoot = Join-Path (Split-Path -Parent $PSCommandPath) 'profile'
New-Item -ItemType Directory -Path $profileRoot -Force | Out-Null
$env:USERPROFILE = $profileRoot
$profileTemp = Join-Path $profileRoot 'AppData\Local\Temp'
New-Item -ItemType Directory -Path $profileTemp -Force | Out-Null
$env:TEMP = $profileTemp
$env:TMP = $profileTemp
Write-Output "Test profile: $profileRoot"
Write-Output "Test temp directory: $profileTemp"
Write-Output 'Profile path ACL diagnostic:'
& icacls.exe $profileRoot
& icacls.exe (Split-Path -Parent $profileRoot)
& icacls.exe $profileTemp
$env:OZMAOS_WINDOWS_TEST_LAUNCH_ROOT = $LaunchRoot
$env:OZMAOS_WINDOWS_TEST_UNSAFE_LAUNCH_ROOT = $UnsafeLaunchRoot
$env:OZMAOS_WINDOWS_TEST_REPARSE_LAUNCH_ROOT = $ReparseLaunchRoot
$env:OZMAOS_WINDOWS_REQUIRE_SECURITY_FIXTURES = '1'
$env:OZMAOS_WINDOWS_ACL_DIAGNOSTICS = '1'
$env:OZMAOS_WINDOWS_TEST_PING_IMAGE = Join-Path $LaunchRoot 'ping.exe'
Write-Output "OZMAOS_WINDOWS_TEST_LAUNCH_ROOT=$LaunchRoot"
Write-Output "OZMAOS_WINDOWS_TEST_UNSAFE_LAUNCH_ROOT=$UnsafeLaunchRoot"
Write-Output "OZMAOS_WINDOWS_TEST_REPARSE_LAUNCH_ROOT=$ReparseLaunchRoot"
Write-Output "OZMAOS_WINDOWS_TEST_PING_IMAGE=$env:OZMAOS_WINDOWS_TEST_PING_IMAGE"
& $TestBinary --nocapture
$testExitCode = $LASTEXITCODE
exit $testExitCode
'@ | Set-Content -LiteralPath $wrapperPath -Encoding utf8

        $pwshPath = (Get-Process -Id $PID).Path
        $arguments = "-NoLogo -NoProfile -File `"$wrapperPath`" -TestBinary `"$isolatedBinary`" -ExpectedUserSid `"$($userSid.Value)`" -LaunchRoot `"$binaryRoot`" -UnsafeLaunchRoot `"$unsafeBinaryRoot`" -ReparseLaunchRoot `"$reparseBinaryRoot`" -ProtectedRoot `"$accountRoot`" -WriteProbe `"$rootWriteProbe`""
        $process = Start-Process `
            -FilePath $pwshPath `
            -ArgumentList $arguments `
            -WorkingDirectory $workRoot `
            -Credential $credential `
            -LoadUserProfile `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath `
            -PassThru `
            -Wait

        Write-ProcessOutput $stdoutPath 'Standard-user Windows host tests (stdout)'
        Write-ProcessOutput $stderrPath 'Standard-user Windows host tests (stderr)'
        if ($process.ExitCode -ne 0) {
            $scriptExitCode = $process.ExitCode
            Write-Error "The standard-user Windows host test harness failed with exit code $scriptExitCode."
        } else {
            Write-Host "The complete Windows host test harness passed under standard account $userName ($($userSid.Value))."
        }
    } finally {
        Pop-Location
    }
} catch {
    Write-Error $_
    if ($scriptExitCode -eq 0) {
        $scriptExitCode = 1
    }
} finally {
    if ($null -ne $process -and !$process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        Wait-Process -Id $process.Id -Timeout 10 -ErrorAction SilentlyContinue
    }
    if ($accountCreated) {
        try {
            $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($userSid.Value)'" -ErrorAction SilentlyContinue
            if ($null -ne $profile -and !$profile.Loaded) {
                Remove-CimInstance -InputObject $profile -ErrorAction Stop
            } elseif ($null -ne $profile -and $profile.Loaded) {
                Write-Warning "Temporary user profile remains loaded; runner teardown will remove it."
            }
        } catch {
            Write-Warning "Could not remove the temporary user profile: $_"
        }
        Remove-LocalUser -Name $userName -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $accountRoot) {
        try {
            Remove-Item -LiteralPath $accountRoot -Recurse -Force -ErrorAction Stop
        } catch {
            Write-Warning "Could not remove the temporary test directory: $_"
        }
    }
    Remove-Item -LiteralPath $rootWriteProbe, $rootRenamed -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue
    if ($null -ne $password) {
        $password.Dispose()
    }
}

exit $scriptExitCode
