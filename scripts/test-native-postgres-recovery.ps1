# SPDX-License-Identifier: AGPL-3.0-only
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerBinary,
    [Parameter(Mandatory)][string]$FixtureBinary
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows) { throw 'This controller requires PowerShell on Windows.' }
$worktree = Split-Path -Parent $PSScriptRoot
$serverBinary = (Resolve-Path -LiteralPath $ServerBinary).Path
$driver = (Resolve-Path -LiteralPath $FixtureBinary).Path
$localAppData = (Resolve-Path -LiteralPath $env:LOCALAPPDATA).Path
$parent = Join-Path $localAppData ('Scoplen-postgres-recovery-' + [guid]::NewGuid().ToString('N'))
$containerId = $null
$server = $null
$consumer = $null
$passed = $false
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
    $env:POSTGRES_PASSWORD = $password
    try {
        $create = @('create','--pull=never','--name',"scoplen-pg-recovery-$nonce",'--label',"$label=$nonce",
            '--publish',"127.0.0.1:$($pgPort):5432",'--env',"POSTGRES_DB=$db",'--env',"POSTGRES_USER=$user",
            '--env','POSTGRES_PASSWORD',$image)
        $containerId = docker.exe @ctx @create
        Check-Exit 'PostgreSQL creation'
    } finally { Remove-Item Env:POSTGRES_PASSWORD }
    $identity = docker.exe @ctx inspect --format '{{index .Config.Labels "com.scoplen.pg-recovery"}} {{.Image}}' $containerId
    if ($LASTEXITCODE -ne 0 -or $identity -cne "$nonce $imageId") { throw 'Unexpected container identity.' }
    docker.exe @ctx start $containerId | Out-Null
    Check-Exit 'PostgreSQL start'
    Wait-Database
    $apiPort = Get-LoopbackPort
    & $driver prepare $fixture --postgres-config $pgConfig --port $apiPort *> (Join-Path $parent 'prepare.log')
    Check-Exit 'Public fixture prepare'
    [IO.File]::AppendAllText($config,"`n[organizations]`nallow_creation = true`n")
    $serverLog = Join-Path $parent 'server.log'
    $startParams = @{
        FilePath = $serverBinary
        ArgumentList = @('--config',('"{0}"' -f $config))
        WindowStyle = 'Hidden'
        PassThru = $true
        RedirectStandardOutput = $serverLog
        RedirectStandardError = Join-Path $parent 'server-error.log'
    }
    $server = Start-Process @startParams
    $serverPid = $server.Id
    if ((Wait-Http '/readyz' '200') -cne 'ready200') { throw 'Unexpected ready body.' }
    & $driver bootstrap $fixture --server-log $serverLog *> (Join-Path $parent 'bootstrap.log')
    Check-Exit 'Public bootstrap'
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
