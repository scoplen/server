# SPDX-License-Identifier: AGPL-3.0-only
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerBinary,
    [Parameter(Mandatory)][string]$FixtureBinary,
    [string]$ClientCoreBinary,
    [switch]$VerifyPostgresTls
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows) { throw 'This controller requires PowerShell on Windows.' }
$worktree = Split-Path -Parent $PSScriptRoot
$serverBinary = (Resolve-Path -LiteralPath $ServerBinary).Path
$driver = (Resolve-Path -LiteralPath $FixtureBinary).Path
if ($ClientCoreBinary -and -not (Test-Path -LiteralPath $ClientCoreBinary -PathType Leaf)) {
    throw 'ClientCoreBinary must be a file.'
}
$client = if ($ClientCoreBinary) { (Resolve-Path -LiteralPath $ClientCoreBinary).Path }
$localAppData = (Resolve-Path -LiteralPath $env:LOCALAPPDATA).Path
$parent = Join-Path $localAppData ('Scoplen-postgres-recovery-' + [guid]::NewGuid().ToString('N'))
$containerId = $null
$server = $null
$consumer = $null
$passed = $false
$serverDatabaseUrl = $null
$ctx = @('--context', 'desktop-linux')
if ((docker.exe context inspect desktop-linux --format '{{.Endpoints.docker.Host}}') -ne 'npipe:////./pipe/dockerDesktopLinuxEngine') {
    throw 'Local Docker Desktop is required.'
}
if ((Get-ChildItem Env:SPL_*) -or $env:POSTGRES_PASSWORD) {
    throw 'Unset SPL_* overrides and POSTGRES_PASSWORD before starting the isolated fixture.'
}
$overlay = [IO.File]::ReadAllText((Join-Path $Worktree 'deploy/compose.postgres.yaml'))
$image = [regex]::Match($overlay, '(?m)^    image: (postgres:[^\s]+@sha256:[0-9a-f]{64})\r?$').Groups[1].Value
if (-not $image) { throw 'Pinned image not found.' }
$imageId = docker.exe @ctx image inspect $image --format '{{.Id}}'
if ($LASTEXITCODE -ne 0 -or $imageId -notmatch '^sha256:[0-9a-f]{64}$') {
    throw 'The PostgreSQL image pinned in deploy/compose.postgres.yaml must already be cached.'
}
$nonce = [guid]::NewGuid().ToString('N')
$label = 'com.scoplen.pg-recovery'
$db = "scoplen_fixture_$nonce"
$user = 'scoplen_fixture'
$password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$fixture = Join-Path $parent 'personal'
$pgConfig = Join-Path $parent 'pg.json'
$config = Join-Path $fixture 'server.toml'
$ca = Join-Path $fixture 'ca.pem'

function Get-LoopbackPort {
    $tcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $tcp.Start()
    try { $tcp.LocalEndpoint.Port } finally { $tcp.Stop() }
}
function Check-Exit([string]$stage) {
    if ($LASTEXITCODE -ne 0) { throw "$stage failed." }
}
function Wait-Database {
    for ($n = 0; $n -lt 60; $n++) {
        docker.exe @ctx exec $containerId pg_isready -q -h '127.0.0.1' -U $user -d $db
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Milliseconds 250
    }
    throw 'PostgreSQL readiness timed out.'
}
function Wait-Http([string]$path, [string]$status) {
    $argsCurl = @('--silent','--max-time','2','--noproxy','*','--ssl-revoke-best-effort',
        '--resolve',"localhost:$($apiPort):127.0.0.1",'--cacert',$ca,'--write-out','%{http_code}',
        "https://localhost:$apiPort$path")
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while ([DateTime]::UtcNow -lt $deadline -and -not $server.HasExited) {
        $answer = curl.exe @argsCurl 2>$null
        if ($LASTEXITCODE -eq 0 -and $answer -is [string] -and $answer.EndsWith($status)) { return $answer }
        Start-Sleep -Milliseconds 200
    }
    throw "Unexpected status for $path. Expected $status."
}
function Start-OwnedServer([string]$logName, [string]$databaseUrl = $serverDatabaseUrl) {
    $savedUrl = [Environment]::GetEnvironmentVariable('SPL_STORAGE_DATABASE_URL', 'Process')
    try {
        if ($databaseUrl) {
            [Environment]::SetEnvironmentVariable('SPL_STORAGE_DATABASE_URL', $databaseUrl, 'Process')
        }
        Start-Process -FilePath $serverBinary -ArgumentList @('--config', ('"{0}"' -f $config)) `
            -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $parent "$logName.log") `
            -RedirectStandardError (Join-Path $parent "$logName-error.log")
    } finally {
        if ($databaseUrl) {
            if ($null -eq $savedUrl) {
                Remove-Item Env:SPL_STORAGE_DATABASE_URL -ErrorAction SilentlyContinue
            } else {
                [Environment]::SetEnvironmentVariable('SPL_STORAGE_DATABASE_URL', $savedUrl, 'Process')
            }
        }
    }
}
function New-VerifiedPostgresUrl([string]$name, [string]$trustRoot) {
    'postgres://{0}:{1}@{2}:{3}/{4}?sslmode=verify-full&sslrootcert={5}' -f
        $user,$password,$name,$pgPort,$db,[Uri]::EscapeDataString($trustRoot)
}
function Assert-PostgresStartupRejected([string]$check, [string]$databaseUrl, [string]$expectedError) {
    $process = Start-OwnedServer $check $databaseUrl
    try {
        if (-not $process.WaitForExit(45000) -or $process.ExitCode -eq 0 -or
            -not (Select-String -LiteralPath (Join-Path $parent "$check-error.log") -Pattern $expectedError -Quiet)) {
            throw "Unexpected Scoplen startup result for $check. See the private diagnostics."
        }
    } finally { Stop-OwnedProcess $process }
}
function Confirm-PostgresTls {
    $sql = @'
SELECT COUNT(*) > 0 AND bool_and(s.ssl)
FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid)
WHERE a.datname = current_database() AND a.usename = current_user AND a.client_addr IS NOT NULL;
'@
    $encrypted = docker.exe @ctx exec $containerId psql -XwAt -U $user -d $db -c $sql
    if ($LASTEXITCODE -ne 0 -or $encrypted -cne 't') {
        throw 'Expected all live Scoplen PostgreSQL connections to use TLS.'
    }
}
function Confirm-PersonalTls {
    $chain = [Security.Cryptography.X509Certificates.X509ChainPolicy]::new()
    $chain.TrustMode = 'CustomRootTrust'
    $chain.CustomTrustStore.ImportFromPemFile($ca)
    # The disposable CA has no revocation service.
    $chain.RevocationMode = 'NoCheck'
    $options = [Net.Security.SslClientAuthenticationOptions]::new()
    $options.TargetHost = 'localhost'
    $options.CertificateChainPolicy = $chain
    $options.EnabledSslProtocols = 'Tls13'
    $options.ApplicationProtocols = [Collections.Generic.List[Net.Security.SslApplicationProtocol]]::new()
    $options.ApplicationProtocols.Add([Net.Security.SslApplicationProtocol]::Http2)
    $timeout = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(5))
    $socket = [Net.Sockets.TcpClient]::new()
    try {
        $socket.Connect([Net.IPAddress]::Loopback, $apiPort)
        $stream = [Net.Security.SslStream]::new($socket.GetStream())
        try {
            [void]$stream.AuthenticateAsClientAsync($options, $timeout.Token).GetAwaiter().GetResult()
            if ($stream.SslProtocol -ne 'Tls13' -or
                $stream.NegotiatedApplicationProtocol -ne [Net.Security.SslApplicationProtocol]::Http2) {
                throw 'The loopback endpoint did not negotiate TLS 1.3 and h2.'
            }
        } finally { $stream.Dispose() }
    } finally {
        $socket.Dispose()
        $timeout.Dispose()
    }
}
function Wait-ClientGate([string]$name, [int]$seconds) {
    $path = Join-Path $clientGate $name
    $deadline = [DateTime]::UtcNow.AddSeconds($seconds)
    while (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        if ($consumer.HasExited -or [DateTime]::UtcNow -ge $deadline) {
            throw "The Personal Host check did not reach $name. See private diagnostics."
        }
        Start-Sleep -Milliseconds 100
    }
}
function Start-ClientConsumer {
    $descriptor = Get-Content -Raw -LiteralPath (Join-Path $fixture 'descriptor.json') | ConvertFrom-Json -AsHashtable
    $origin = "https://localhost:$apiPort"
    if ($descriptor.Count -ne 4 -or $descriptor.disposable -isnot [bool] -or -not $descriptor.disposable -or
        $descriptor.operator_lifecycle_verified -isnot [bool] -or -not $descriptor.operator_lifecycle_verified -or
        $descriptor.origin -cne $origin -or $descriptor.ca_certificate -cne $ca) {
        throw 'Unexpected disposable HTTPS descriptor.'
    }
    $clientDescriptor = Join-Path $parent 'client-descriptor.json'
    [IO.File]::WriteAllText($clientDescriptor, (@{
        disposable = $true
        origin = $origin
        ca_certificate = $ca
    } | ConvertTo-Json -Compress))
    $overrides = @{
        SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT = $clientDescriptor
        SCOPLEN_LIVE_HOST_RESTART_DIR = $clientGate
        TEMP = $parent
        TMP = $parent
        TMPDIR = $parent
    }
    $saved = @{}
    try {
        foreach ($key in $overrides.Keys) {
            $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
            [Environment]::SetEnvironmentVariable($key, $overrides[$key], 'Process')
        }
        Start-Process -FilePath $client -ArgumentList @($clientTest, '--exact', '--test-threads=1') `
            -WindowStyle Hidden -PassThru -RedirectStandardOutput $clientLog `
            -RedirectStandardError (Join-Path $parent 'client-error.log')
    } finally {
        foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process') }
    }
}
function Wait-RecoveryGate([string]$name) {
    $gate = Join-Path $fixture "postgres-recovery.$name"
    $deadline = [DateTime]::UtcNow.AddSeconds(100)
    while (-not (Test-Path -LiteralPath $gate) -or (Get-Content -Raw -LiteralPath $gate) -cne "ready`n") {
        if ($consumer.HasExited -or [DateTime]::UtcNow -gt $deadline) { throw "Verifier failed at $name." }
        Start-Sleep -Milliseconds 100
    }
}
function Write-RecoverySignal([string]$name) {
    [IO.File]::WriteAllText((Join-Path $fixture "postgres-recovery.$name"), "continue`n")
}
function Stop-OwnedProcess([System.Diagnostics.Process]$instance) {
    if ($null -eq $instance) { return }
    if (-not $instance.HasExited) { Stop-Process -InputObject $instance }
    if (-not $instance.WaitForExit(10000)) { throw 'Owned process did not stop.' }
}

function Remove-OwnedDatabase {
    if ($null -eq $containerId) { return }
    if ($containerId -notmatch '^[0-9a-f]{64}$') { throw 'Unexpected disposable container ID.' }
    $ownership = docker.exe @ctx inspect --format '{{index .Config.Labels "com.scoplen.pg-recovery"}}' $containerId
    if ($LASTEXITCODE -ne 0 -or $ownership -cne $nonce) {
        throw 'Unable to confirm the disposable PostgreSQL container ownership.'
    }
    docker.exe @ctx stop --time 10 $containerId | Out-Null
    Check-Exit 'PostgreSQL cleanup stop'
    docker.exe @ctx rm --volumes $containerId | Out-Null
    Check-Exit 'PostgreSQL container and volume cleanup'
}

try {
    New-Item -ItemType Directory -Path $parent | Out-Null
    $owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = Get-Acl -LiteralPath $parent
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $owner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $parent -AclObject $acl

    $pgPort = Get-LoopbackPort
    $conn = @{ database_url = 'postgres://{0}:{1}@127.0.0.1:{2}/{3}' -f $user,$password,$pgPort,$db }
    [IO.File]::WriteAllText($pgConfig,($conn | ConvertTo-Json -Compress))
    $pgTlsFixture = Join-Path $parent 'postgres-tls'
    if ($VerifyPostgresTls) {
        & $driver prepare $pgTlsFixture *> (Join-Path $parent 'postgres-tls-prepare.log')
        Check-Exit 'PostgreSQL fixture certificate preparation'
        # The helper generates an independent CA and a leaf with only the localhost DNS SAN.
        $startPostgres = 'set -eu; chown postgres:postgres /tmp/scoplen-pg.pem /tmp/scoplen-pg-key.pem; chmod 0644 /tmp/scoplen-pg.pem; chmod 0600 /tmp/scoplen-pg-key.pem; exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/scoplen-pg.pem -c ssl_key_file=/tmp/scoplen-pg-key.pem'
    }
    $env:POSTGRES_PASSWORD = $password
    try {
        $create = @('create','--pull=never','--name',"scoplen-pg-recovery-$nonce",'--label',"$label=$nonce",
            '--publish',"127.0.0.1:$($pgPort):5432",'--env',"POSTGRES_DB=$db",'--env',"POSTGRES_USER=$user",
            '--env','POSTGRES_PASSWORD')
        if ($VerifyPostgresTls) {
            $create += @('--entrypoint','/bin/sh',$image,'-ec',$startPostgres)
        } else {
            $create += $image
        }
        $containerId = docker.exe @ctx @create
        Check-Exit 'PostgreSQL creation'
    } finally { Remove-Item Env:POSTGRES_PASSWORD }
    $identity = docker.exe @ctx inspect --format '{{index .Config.Labels "com.scoplen.pg-recovery"}} {{.Image}}' $containerId
    if ($LASTEXITCODE -ne 0 -or $identity -cne "$nonce $imageId") { throw 'Unexpected container identity.' }
    if ($VerifyPostgresTls) {
        docker.exe @ctx cp (Join-Path $pgTlsFixture 'localhost.pem') "${containerId}:/tmp/scoplen-pg.pem"
        Check-Exit 'Install disposable PostgreSQL certificate'
        docker.exe @ctx cp (Join-Path $pgTlsFixture 'localhost-key.pem') "${containerId}:/tmp/scoplen-pg-key.pem"
        Check-Exit 'Install disposable PostgreSQL key'
    }
    docker.exe @ctx start $containerId | Out-Null
    Check-Exit 'PostgreSQL start'
    Wait-Database
    $apiPort = Get-LoopbackPort
    & $driver prepare $fixture --postgres-config $pgConfig --port $apiPort *> (Join-Path $parent 'prepare.log')
    Check-Exit 'Public fixture prepare'
    if (-not $client) { [IO.File]::AppendAllText($config,"`n[organizations]`nallow_creation = true`n") }
    if ($VerifyPostgresTls) {
        # Keep the fixture admission descriptor on its original loopback-only URL.
        # The Scoplen process reads the verified URL through the storage configuration override.
        $pgCa = Join-Path $pgTlsFixture 'ca.pem'
        $serverDatabaseUrl = New-VerifiedPostgresUrl 'localhost' $pgCa
        Assert-PostgresStartupRejected 'postgres-wrong-hostname' (New-VerifiedPostgresUrl '127.0.0.1' $pgCa) `
            'certificate not valid for name|NotValidForName'
        # The independent CAs have the same subject, so the wrong public key can fail signature verification.
        Assert-PostgresStartupRejected 'postgres-wrong-ca' (New-VerifiedPostgresUrl 'localhost' $ca) `
            'invalid peer certificate: (BadSignature|UnknownIssuer)'
    }
    $serverLog = Join-Path $parent 'server.log'
    $server = Start-OwnedServer 'server'
    $serverPid = $server.Id
    if ((Wait-Http '/readyz' '200') -cne 'ready200') { throw 'Unexpected ready body.' }
    if ($VerifyPostgresTls) {
        Confirm-PostgresTls
        Write-Output 'Verified the Scoplen PostgreSQL TLS connection and rejected an incorrect hostname and CA.'
    }
    & $driver bootstrap $fixture --server-log $serverLog *> (Join-Path $parent 'bootstrap.log')
    Check-Exit 'Public bootstrap'
    if ($client) {
        $clientTest = 'personal_server::live_server::password_entry::personal_add_host::live_personal_add_host_background_and_reconnect'
        $clientLog = Join-Path $parent 'client.log'
        $clientGate = Join-Path $parent 'client-restart'
        $databaseStart = docker.exe @ctx inspect --format '{{.State.StartedAt}}' $containerId
        Check-Exit 'Read PostgreSQL instance start time'
        Confirm-PersonalTls
        $consumer = Start-ClientConsumer
        Wait-ClientGate 'stop.ready' 120
        Stop-OwnedProcess $server
        [IO.File]::WriteAllText((Join-Path $clientGate 'stopped.ready'), '')
        Wait-ClientGate 'restart.ready' 35
        $server = Start-OwnedServer 'server-restarted'
        if ((Wait-Http '/readyz' '200') -cne 'ready200') { throw 'Restarted Server did not become ready.' }
        if ($VerifyPostgresTls) { Confirm-PostgresTls }
        Confirm-PersonalTls
        if (-not $consumer.WaitForExit(90000) -or $consumer.ExitCode -ne 0) {
            throw 'Personal Host reconnect check failed. See private diagnostics.'
        }
        $success = '^test ' + [regex]::Escape($clientTest) + ' \.\.\. ok$'
        if (-not (Select-String -LiteralPath $clientLog -Pattern $success -Quiet)) {
            throw 'The requested exact Personal Host test did not report success.'
        }
        $databaseState = docker.exe @ctx inspect --format '{{.State.Running}} {{.State.StartedAt}}' $containerId
        if ($LASTEXITCODE -ne 0 -or $databaseState -cne "true $databaseStart" -or $server.Id -eq $serverPid) {
            throw 'Expected a new Scoplen process and the original running PostgreSQL instance.'
        }
        Write-Output "Scoplen restarted ($serverPid -> $($server.Id)). PostgreSQL stayed running."
        Write-Output 'Verified TLS 1.3 and h2 before and after restart. The independent Devices synchronized a new Personal Host and caught up after their offline save.'
        $passed = $true
        return
    }
    $verifyParams = @{
        FilePath = $driver
        ArgumentList = @('verify-postgres-recovery',('"{0}"' -f $fixture))
        WindowStyle = 'Hidden'
        PassThru = $true
        RedirectStandardOutput = Join-Path $parent 'verify.log'
        RedirectStandardError = Join-Path $parent 'verify-error.log'
    }
    $consumer = Start-Process @verifyParams
    Wait-RecoveryGate 'ready'
    docker.exe @ctx stop --time 10 $containerId | Out-Null
    Check-Exit 'PostgreSQL interruption'
    if ((docker.exe @ctx inspect --format '{{.State.Running}}' $containerId) -cne 'false') { throw 'Database still running.' }
    if ((Wait-Http '/healthz' '200') -cne 'ok200') { throw 'Unexpected health response.' }
    Wait-Http '/readyz' '503' | Out-Null
    Write-RecoverySignal 'down'
    Wait-RecoveryGate 'denied'
    docker.exe @ctx start $containerId | Out-Null
    Check-Exit 'PostgreSQL restart'
    Wait-Database
    if ((Wait-Http '/readyz' '200') -cne 'ready200' -or $server.HasExited -or $server.Id -ne $serverPid) {
        throw 'Original server did not regain readiness.'
    }
    if ($VerifyPostgresTls) { Confirm-PostgresTls }
    Write-RecoverySignal 'resume'
    if (-not $consumer.WaitForExit(60000) -or $consumer.ExitCode -ne 0) { throw 'Public recovery verifier failed.' }
    Write-Output "Scoplen PID $serverPid remained active. Readiness 200 -> 503 -> 200."
    Write-Output 'Personal and team reads returned typed retryable 503 without changes. Original Devices recovered data and team isolation.'
    $passed = $true
} finally {
    try {
        try { Stop-OwnedProcess $consumer } finally { Stop-OwnedProcess $server }
    } finally {
        try { Remove-OwnedDatabase } finally {
            if (Test-Path -LiteralPath $pgConfig) { Remove-Item -LiteralPath $pgConfig }
        }
    }
    if (Test-Path -LiteralPath $parent) {
        if ($passed) {
            $ownedParent = Get-Item -LiteralPath $parent
            if ($ownedParent.FullName -cne $parent -or $ownedParent.Parent.FullName -cne $localAppData -or
                ($ownedParent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Unexpected fixture ownership at cleanup.'
            }
            Remove-Item -Force -Recurse -LiteralPath $ownedParent.FullName
        } else {
            Write-Output "The isolated fixture was stopped. Private diagnostics remain in $parent."
        }
    }
}
