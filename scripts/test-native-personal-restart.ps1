# SPDX-License-Identifier: AGPL-3.0-only
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerBinary,
    [Parameter(Mandatory)][string]$FixtureBinary
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows) { throw 'This controller requires PowerShell on Windows.' }
if (Get-ChildItem Env:SPL_*) { throw 'Unset all SPL_* environment overrides before starting the fixture.' }
$serverPath = (Resolve-Path -LiteralPath $ServerBinary).Path
$helperPath = (Resolve-Path -LiteralPath $FixtureBinary).Path
$localAppData = (Resolve-Path -LiteralPath $env:LOCALAPPDATA).Path
$parent = Join-Path $localAppData ('Scoplen-native-personal-' + [guid]::NewGuid().ToString('N'))
$fixture = Join-Path $parent 'personal'
$config = Join-Path $fixture 'server.toml'
$ca = Join-Path $fixture 'ca.pem'
$serverProcess = $null
$checkProcess = $null
$complete = $false

function Start-OwnedServer([string]$phase) {
    Start-Process -FilePath $serverPath -WindowStyle Hidden -PassThru `
        -ArgumentList @('--config', ('"{0}"' -f $config)) `
        -RedirectStandardOutput (Join-Path $fixture "server-$phase.log") `
        -RedirectStandardError (Join-Path $fixture "server-$phase-error.log")
}

function Stop-OwnedProcess([System.Diagnostics.Process]$process) {
    if ($null -eq $process) { return }
    if (-not $process.HasExited) { Stop-Process -InputObject $process }
    if (-not $process.WaitForExit(10000)) { throw 'An owned fixture process did not stop.' }
}

function Wait-OwnedServer([System.Diagnostics.Process]$process, [int]$port) {
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        if ($process.HasExited) { throw 'The isolated server exited before readiness. See private diagnostics.' }
        curl.exe --silent --fail --max-time 1 --noproxy '*' --ssl-revoke-best-effort `
            --resolve "localhost:${port}:127.0.0.1" --cacert $ca "https://localhost:$port/readyz" *> $null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Milliseconds 200
    }
    throw 'The isolated server did not become ready.'
}

try {
    New-Item -ItemType Directory -Path $parent | Out-Null
    $owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = Get-Acl -LiteralPath $parent
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $owner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $parent -AclObject $acl

    & $helperPath prepare $fixture
    if ($LASTEXITCODE -ne 0) { throw 'Isolated fixture preparation failed.' }
    $configText = [IO.File]::ReadAllText($config)
    $match = [regex]::Match($configText, '(?m)^listen_port = ([0-9]+)$')
    if (-not $match.Success) { throw 'The fixture does not declare a loopback port.' }
    $port = [int]$match.Groups[1].Value
    [IO.File]::AppendAllText($config, "`n[organizations]`nallow_creation = true`n")

    $serverProcess = Start-OwnedServer 'before'
    Wait-OwnedServer $serverProcess $port
    & $helperPath bootstrap $fixture --server-log (Join-Path $fixture 'server-before.log')
    if ($LASTEXITCODE -ne 0) { throw 'Public Operator bootstrap failed.' }

    $checkProcess = Start-Process -FilePath $helperPath -WindowStyle Hidden -PassThru `
        -ArgumentList @('verify-account', ('"{0}"' -f $fixture), '--with-team', '--across-restart') `
        -RedirectStandardOutput (Join-Path $fixture 'consumer.log') `
        -RedirectStandardError (Join-Path $fixture 'consumer-error.log')
    $ready = Join-Path $fixture 'team-restart.ready'
    $deadline = [DateTime]::UtcNow.AddSeconds(120)
    while (-not (Test-Path -LiteralPath $ready) -or (Get-Content -Raw -LiteralPath $ready) -ne "ready`n") {
        if ($checkProcess.HasExited -or [DateTime]::UtcNow -ge $deadline) {
            throw 'The public Account check did not reach its restart checkpoint.'
        }
        Start-Sleep -Milliseconds 100
    }
    $before = $serverProcess.Id
    Stop-OwnedProcess $serverProcess
    $serverProcess = Start-OwnedServer 'after'
    Wait-OwnedServer $serverProcess $port
    $after = $serverProcess.Id
    [IO.File]::WriteAllText((Join-Path $fixture 'team-restart.resume'), "resume`n")
    if (-not $checkProcess.WaitForExit(120000) -or $checkProcess.ExitCode -ne 0) {
        throw 'The public Account check did not complete after restart.'
    }

    & $helperPath verify-audit $fixture *> (Join-Path $fixture 'membership.log')
    if ($LASTEXITCODE -ne 0) { throw 'The public team membership check failed. See private diagnostics.' }

    $receipts = @{
        'account-acceptance.json' = @('account_password_sync_verified', 'account_credential_sync_verified', 'account_credential_isolation_verified')
        'team-acceptance.json' = @('team_creation_personal_sync_verified', 'team_settings_personal_sync_verified', 'team_account_isolation_verified')
        'team-restart-acceptance.json' = @('team_membership_restart_verified', 'team_settings_restart_verified', 'team_account_isolation_restart_verified')
        'audit-acceptance.json' = @('audit_device_browser_https_verified', 'audit_current_authority_verified', 'audit_filter_pagination_verified', 'audit_unsigned_ranges_verified')
    }
    foreach ($name in $receipts.Keys) {
        $receipt = Get-Content -Raw -LiteralPath (Join-Path $fixture $name) | ConvertFrom-Json -AsHashtable
        if ($receipt.Count -ne $receipts[$name].Count) { throw "Unexpected receipt fields in $name." }
        foreach ($field in $receipts[$name]) {
            if ($receipt[$field] -isnot [bool] -or -not $receipt[$field]) { throw "Unverified field in $name." }
        }
    }
    Write-Output "Isolated native Personal sync and team restart checks passed ($before -> $after)."
    Write-Output 'Public team invitation, acceptance, authorized reads, and membership withdrawal checks passed.'
    $complete = $true
} finally {
    try {
        Stop-OwnedProcess $checkProcess
    } finally {
        Stop-OwnedProcess $serverProcess
    }
    if (Test-Path -LiteralPath $parent) {
        if ($complete) {
            $root = Get-Item -LiteralPath $parent
            if ($root.Parent.FullName -cne $localAppData) {
                throw 'Unexpected fixture parent during cleanup.'
            }
            if ($root.FullName -cne $parent -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Unexpected fixture path during cleanup.'
            }
            Remove-Item -Force -Recurse -LiteralPath $root.FullName
        } else {
            Write-Output "The isolated fixture was stopped. Private diagnostics remain in $parent."
        }
    }
}
