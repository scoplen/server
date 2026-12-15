# SPDX-License-Identifier: AGPL-3.0-only
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerBinary,
    [Parameter(Mandatory)][string]$FixtureBinary,
    [string]$ConsoleDirectory,
    [string]$RollbackConsoleDirectory,
    [switch]$PersonalOnly
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows) { throw 'This controller requires PowerShell on Windows.' }
if (Get-ChildItem Env:SPL_*) { throw 'Unset all SPL_* environment overrides before starting the fixture.' }
if ([bool]$ConsoleDirectory -ne [bool]$RollbackConsoleDirectory) {
    throw 'Specify both the independent and rollback Console bundles.'
}
if ($ConsoleDirectory) {
    $ConsoleDirectory = (Resolve-Path -LiteralPath $ConsoleDirectory).Path
    $RollbackConsoleDirectory = (Resolve-Path -LiteralPath $RollbackConsoleDirectory).Path
    if ($ConsoleDirectory -eq $RollbackConsoleDirectory) { throw 'Console paths must differ.' }
}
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
    $options = @{}
    if ($ConsoleDirectory) {
        $assets = if ($phase -eq 'after') { $RollbackConsoleDirectory } else { $ConsoleDirectory }
        $options.Environment = @{ SPL_CONSOLE_ASSETS_DIR = $assets }
    }
    Start-Process -FilePath $serverPath -WindowStyle Hidden -PassThru @options `
        -ArgumentList @('--config', ('"{0}"' -f $config)) `
        -RedirectStandardOutput (Join-Path $fixture "server-$phase.log") `
        -RedirectStandardError (Join-Path $fixture "server-$phase-error.log")
}

function Test-OwnedConsole([string]$directory, [int]$port, [bool]$independent) {
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $directory 'manifest.json') | ConvertFrom-Json
    $entry = @($manifest.assets | Where-Object path -eq 'index.html')
    if ($manifest.version -ne 1 -or $entry.Count -ne 1) { throw 'Invalid Console manifest.' }
    $received = Join-Path $parent 'received.bin'
    $binding = $false
    foreach ($asset in $manifest.assets) {
        if ($asset.path -eq 'index.html') {
            $paths = @('/', '/operator', '/setup', '/join-team', '/bind-team')
        } elseif ($asset.path -cmatch '^assets/[A-Za-z0-9_.-]+\.(js|css|woff2|wasm)$') {
            $paths = @('/' + $asset.path)
        } else { throw 'Invalid Console asset path.' }
        foreach ($path in $paths) {
            $status = curl.exe --silent --fail --max-time 10 --noproxy '*' --ssl-revoke-best-effort `
                --resolve "localhost:${port}:127.0.0.1" --cacert $ca --output $received `
                --write-out '%{http_code}' "https://localhost:$port$path"
            if ($LASTEXITCODE -ne 0 -or $status -ne '200' -or
                (Get-FileHash -LiteralPath $received -Algorithm SHA256).Hash -ne $asset.sha256) {
                throw "Installed Console integrity check failed at $path."
            }
            if ($path -cmatch '^/assets/entry\.client-[\w.-]+\.js$') {
                $binding = [IO.File]::ReadAllText($received).Contains('/bind-team')
            }
        }
    }
    if ($binding -ne $independent) { throw 'Unexpected hosted Team entry in the installed Console.' }
    Write-Output "Verified five HTTPS entry points and $($manifest.assets.Count) manifest assets. Independent Console: $independent."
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
    $accountArguments = @('verify-account', ('"{0}"' -f $fixture), '--across-restart')
    $checkpoint = 'personal-restart'
    if (-not $PersonalOnly) {
        [IO.File]::AppendAllText($config, "`n[organizations]`nallow_creation = true`n")
        $accountArguments += '--with-team'
        $checkpoint = 'team-restart'
    }

    $serverProcess = Start-OwnedServer 'before'
    Wait-OwnedServer $serverProcess $port
    if ($ConsoleDirectory) { Test-OwnedConsole $ConsoleDirectory $port $true }
    & $helperPath bootstrap $fixture --server-log (Join-Path $fixture 'server-before.log')
    if ($LASTEXITCODE -ne 0) { throw 'Public Operator bootstrap failed.' }

    $checkProcess = Start-Process -FilePath $helperPath -WindowStyle Hidden -PassThru `
        -ArgumentList $accountArguments `
        -RedirectStandardOutput (Join-Path $fixture 'consumer.log') `
        -RedirectStandardError (Join-Path $fixture 'consumer-error.log')
    $ready = Join-Path $fixture "$checkpoint.ready"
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
    if ($ConsoleDirectory) { Test-OwnedConsole $RollbackConsoleDirectory $port $false }
    $after = $serverProcess.Id
    $resumeSignal = Join-Path $fixture "$checkpoint.resume"
    $pendingSignal = "$resumeSignal.pending"
    [IO.File]::WriteAllText($pendingSignal, "resume`n")
    [IO.File]::Move($pendingSignal, $resumeSignal)
    if (-not $checkProcess.WaitForExit(120000) -or $checkProcess.ExitCode -ne 0) {
        throw 'The public Account check did not complete after restart.'
    }

    $receipts = @{
        'account-acceptance.json' = @('account_password_sync_verified', 'account_credential_sync_verified', 'account_credential_isolation_verified')
    }
    if ($PersonalOnly) {
        $receipts['personal-restart-acceptance.json'] = @(
            'personal_restart_existing_host_verified',
            'personal_restart_cross_device_write_verified',
            'personal_restart_team_creation_denied'
        )
    } else {
        & $helperPath verify-audit $fixture *> (Join-Path $fixture 'membership.log')
        if ($LASTEXITCODE -ne 0) { throw 'The public team membership check failed. See private diagnostics.' }
        $receipts['team-acceptance.json'] = @('team_creation_personal_sync_verified', 'team_settings_personal_sync_verified', 'team_account_isolation_verified')
        $receipts['team-restart-acceptance.json'] = @('team_membership_restart_verified', 'team_settings_restart_verified', 'team_account_isolation_restart_verified')
        $receipts['audit-acceptance.json'] = @('audit_device_browser_https_verified', 'audit_current_authority_verified', 'audit_filter_pagination_verified', 'audit_unsigned_ranges_verified')
    }
    foreach ($name in $receipts.Keys) {
        $receipt = Get-Content -Raw -LiteralPath (Join-Path $fixture $name) | ConvertFrom-Json -AsHashtable
        if ($receipt.Count -ne $receipts[$name].Count) { throw "Unexpected receipt fields in $name." }
        foreach ($field in $receipts[$name]) {
            if ($receipt[$field] -isnot [bool] -or -not $receipt[$field]) { throw "Unverified field in $name." }
        }
    }
    if ($ConsoleDirectory) {
        Stop-OwnedProcess $serverProcess
        $serverProcess = Start-OwnedServer 'restored'
        Wait-OwnedServer $serverProcess $port
        Test-OwnedConsole $ConsoleDirectory $port $true
    }
    if ($PersonalOnly) {
        Write-Output "Isolated Personal-only restart passed ($before -> $after). Existing encrypted data, cross-Device writes and team creation denial were verified."
    } else {
        Write-Output "Isolated native Personal sync and team restart checks passed ($before -> $after)."
        Write-Output 'Public team invitation, acceptance, authorized reads, and membership withdrawal checks passed.'
    }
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
