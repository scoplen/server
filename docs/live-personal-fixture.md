# Disposable public Personal HTTPS fixture

## Purpose and boundary

`personal_live_bootstrap` prepares an independent integration deployment from a clean server
checkout. It uses the production `spl-server` binary, real localhost HTTPS, the maintained
software passkey authenticator already used in server tests, and only public Operator
setup/login/logout APIs and verifies the eight retired invitation/enrollment/pairing API routes
and the old `/pair` landing return 404. The separate `verify-account` command exercises real
Account password entry and encrypted Host/Credential synchronization using two independent
Accounts, each with two independently generated Devices.
The separate `prepare-browser-accounts` command registers two disposable password Accounts
and exports private password files for browser team acceptance. None of these commands seeds
identity tables, opens SQL connections, manages a server process,
creates/drops a PostgreSQL database, or installs a CA
in the operating system. Physical passkeys and browser interaction require separate coverage.

Build both programs from this checkout; old cached example binaries are not a substitute:

```text
cargo build --locked -p scoplen-server --bin spl-server --example personal_live_bootstrap
cargo test --locked -p scoplen-server --example personal_live_bootstrap
```

The examples below use the default `target` directory. If `CARGO_TARGET_DIR` is set, use its
`debug` directory instead. Unset all `SPL_*` variables before preparing **and starting** the
fixture: production environment overrides must not redirect it to another listener/database.

The fixture directory must be new, outside every Git checkout, below an existing private
parent. On Unix the helper creates it with `0700` and each file with `0600`. On Windows, files
inherit the parent's ACL; choose a parent limited to your Windows account before proceeding.
The helper does not restrict or validate Windows ACLs. Never use a shared directory or a real
deployment, passkey, account or database. TLS roots stay local to each test consumer.

On Windows, preparation records ordinary absolute local-drive paths after canonicalizing the
existing parent and confirming that removing Rust's verbatim drive prefix preserves the resolved
directory. Bootstrap uses the same normalization and compares every configured
fixture path exactly. UNC and device paths are rejected. Production Windows path and ACL
admission still applies unchanged; preparation does not admit an existing data directory or
repair its permissions.

## Windows PowerShell

Run these commands from the server checkout. Select an unused port; if another process wins
the port between preparation and startup, stop this attempt and prepare a new fixture.

```powershell
$fixtureParent = Join-Path $env:LOCALAPPDATA ('Scoplen-fixture-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixtureParent | Out-Null
$fixtureOwner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$fixtureAcl = Get-Acl -LiteralPath $fixtureParent
$fixtureAcl.SetAccessRuleProtection($true, $false)
$fixtureAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
  $fixtureOwner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl -LiteralPath $fixtureParent -AclObject $fixtureAcl
$fixture = Join-Path $fixtureParent 'personal'
$helper = (Resolve-Path 'target/debug/examples/personal_live_bootstrap.exe').Path
$server = (Resolve-Path 'target/debug/spl-server.exe').Path
$port = 18443
& $helper prepare $fixture --port $port
if ($LASTEXITCODE -ne 0) { throw 'Fixture preparation failed' }

$serverProcess = Start-Process -FilePath $server -WindowStyle Hidden -PassThru `
  -ArgumentList @('--config', ('"{0}"' -f (Join-Path $fixture 'server.toml'))) `
  -RedirectStandardOutput (Join-Path $fixture 'server.log') `
  -RedirectStandardError (Join-Path $fixture 'server-error.log')
try {
  $ready = $false
  for ($attempt = 0; $attempt -lt 50; $attempt++) {
    & curl.exe --silent --fail --max-time 1 --noproxy '*' --ssl-revoke-best-effort `
      --cacert (Join-Path $fixture 'ca.pem') `
      "https://localhost:$port/readyz" *> $null
    if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    if ($serverProcess.HasExited) { throw 'Disposable server exited; inspect private diagnostics' }
    Start-Sleep -Milliseconds 200
  }
  if (-not $ready) { throw 'Disposable HTTPS server did not become ready' }
  & $helper bootstrap $fixture
  if ($LASTEXITCODE -ne 0) { throw 'Public bootstrap failed; discard this fixture' }
} catch {
  if (-not $serverProcess.HasExited) { Stop-Process -Id $serverProcess.Id }
  throw
}
```

Keep `$serverProcess` while the independent consumer uses `$fixture/descriptor.json`.
Schannel's `--ssl-revoke-best-effort` permits this disposable CA's absent CRL distribution
points; CA, hostname and known revocation verification remain enabled. Never use `--insecure`.
When the consumer finishes, stop only this owned process:

```powershell
if (-not $serverProcess.HasExited) { Stop-Process -Id $serverProcess.Id }
$serverProcess.WaitForExit()
```

After its process and database connections close, remove only the fixture directory stored in
`$fixture`. Retain any failure diagnostics only in private storage until the issue is resolved.

## Linux or macOS shell

The parent made by `mktemp` is private. The helper requires the child to be absent. Keep the
shell alive while the consumer runs so its exit trap can stop the owned server.

```sh
set -eu
umask 077
fixture_parent="$(mktemp -d)"
fixture="$fixture_parent/personal"
helper=target/debug/examples/personal_live_bootstrap
server=target/debug/spl-server
"$helper" prepare "$fixture" --port 18443
"$server" --config "$fixture/server.toml" >"$fixture/server.log" 2>"$fixture/server-error.log" &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null; wait "$server_pid" 2>/dev/null' EXIT INT TERM
ready=false
for attempt in $(seq 1 50); do
  if curl --silent --fail --max-time 1 --noproxy '*' --cacert "$fixture/ca.pem" \
    https://localhost:18443/readyz >/dev/null 2>&1; then ready=true; break; fi
  sleep 0.2
done
test "$ready" = true && "$helper" bootstrap "$fixture"
```

Stop the owned server before removing that fixture and its private parent. On any nonzero
exit, abandon this fixture; do not proceed to a consumer or retry bootstrap automatically.

## PostgreSQL

The caller provisions a new empty disposable database and owns its credentials, process,
connections and eventual deletion. Use a loopback URL with a database name beginning
`scoplen_fixture_`, followed only by lowercase ASCII letters, digits or underscores. URL query
parameters and fragments are rejected so connection options cannot redirect the database.
Do not reuse a database from an earlier run. The helper checks the URL boundary, but does not
connect to check emptiness; the production server performs its normal migrations on startup.

In a separate private file outside the fixture and repository, supply exactly this JSON field,
using credentials provisioned for your disposable database:

```json
{"database_url":"postgres://fixture:synthetic-password@127.0.0.1:5432/scoplen_fixture_example"}
```

The example value is synthetic. Protect the actual input file with the same permissions as the
fixture. Pass its path during preparation:

```text
personal_live_bootstrap prepare <new-fixture-directory> --postgres-config <private-json-file> --port 18443
```

Startup and bootstrap are otherwise identical to SQLite. `server.toml` contains the private
connection URL and must never be printed, committed or uploaded. After stopping the owned
server and all consumers, the caller removes only their disposable database and private inputs.
The helper never carries database administrator privileges or drops data.

## Native Personal and team restart on Windows

Build `spl-server` and `personal_live_bootstrap` from the same checkout using
the commands above. From that checkout, pass their actual paths to the
PowerShell controller.

```powershell
pwsh -File scripts/test-native-personal-restart.ps1 `
  -ServerBinary target/debug/spl-server.exe `
  -FixtureBinary target/debug/examples/personal_live_bootstrap.exe
```

The controller creates a private, fresh SQLite deployment under the current
Windows account, bootstraps the Operator over verified loopback HTTPS, and by default runs
`verify-account --with-team --across-restart`. Two independent native password
Accounts and their approved Devices exchange encrypted Personal data. The
fixture enables native team creation and checks team settings and tenant
isolation before and after an actual server process restart. The controller
then runs `verify-audit` against the restarted instance. It uses native
Accounts to create and accept a named team invitation, checks access against
the current role and policy, and checks denial after suspension and removal.
The controller checks four verifier receipts before reporting success.

Add `-PersonalOnly` to verify encrypted sync after restart on an instance with team
creation disabled. The same controller performs the process restart and verifies
the Personal-only and account receipts. This mode also checks that an authenticated
team creation is refused both before and after the restart.

Successful runs stop both processes and remove their private fixture. Failed
runs stop the owned processes and leave the private diagnostics at the printed
path. Prepare a new fixture for a subsequent attempt. This run covers the local
native HTTPS protocol, SQLite persistence and process recovery. Desktop UI,
Cloud resource provisioning and external deployment have separate acceptance.

For PostgreSQL, use the same controller sequence with
`prepare <new-fixture-directory> --postgres-config <private-json-file>`.
Provision a fresh loopback database as described above. The local run reused
the PostgreSQL 17.11 image pinned in `deploy/compose.postgres.yaml` and used
local object storage. Keep PostgreSQL running while restarting only
`spl-server`. Once the restarted listener is ready, write the exact line
`resume` followed by a line feed to the fixture's `team-restart.resume` file.
Run `verify-audit`
after `verify-account --with-team --across-restart` exits successfully.
Check the same four acceptance receipts, with thirteen true fields in total.
This sequence passed on Windows at
`server@ad3f31c674803a8ca162d270a24bcb733b2c896d`.

## PostgreSQL interruption and recovery on Windows

Use PowerShell 7 on Windows, local Docker Desktop with the Linux engine, and the
PostgreSQL image already cached at the digest in `deploy/compose.postgres.yaml`.
Build both binaries from this checkout using the commands above. Pass their
actual paths to the controller.

```powershell
pwsh -File scripts/test-native-postgres-recovery.ps1 `
  -ServerBinary target/debug/spl-server.exe `
  -FixtureBinary target/debug/examples/personal_live_bootstrap.exe
```

The controller creates a loopback-only PostgreSQL container with an owned data
volume and random credentials. It starts the native Windows service and
bootstraps the Operator over HTTPS using the fixture CA. The public
`verify-postgres-recovery` consumer registers two Accounts, admits their
Devices, exchanges encrypted Hosts, and creates both native teams.

The controller stops PostgreSQL while keeping the Scoplen process running.
Liveness stays at 200 and readiness returns 503. Signed reads of the Personal
vault and team return HTTP 503 with `sync.storage_unavailable` or
`organization.storage_unavailable`, `changed: false`, and `retryable: true`.
The controller restarts PostgreSQL on the same data volume. Once readiness
returns 200, the original Devices refresh their sessions and verify their
encrypted Hosts, own team settings, and cross-team isolation.

Add `-VerifyPostgresTls` to run the same procedure with PostgreSQL TLS. The
controller generates a separate database CA and a certificate for `localhost`.
It sets the server's storage URL to `sslmode=verify-full` with that CA file.
It checks that startup rejects an incorrect hostname and an unrelated CA, then
verifies Scoplen's encrypted database connections before and after recovery.
The default procedure uses the local PostgreSQL plaintext path.

The controller stops the owned processes and removes its PostgreSQL container,
volume, and private input. On failure it leaves the native fixture and logs in
the printed private directory. Prepare a fresh fixture for a subsequent run.
This procedure covers a local database outage with filesystem object storage.
Cloud management outages, Linux Compose with PostgreSQL, and S3 have separate checks.

## Automatic Personal Host sync and Server restart on PostgreSQL

Use the same Windows controller and cached PostgreSQL image with a separately built Client
Core test executable. The [Client development guide](https://github.com/scoplen/client/blob/main/docs/development.md#automatic-personal-host-creation)
identifies the exact live test. Build that test executable with `--no-run` and pass its actual
path to the controller.

```powershell
pwsh -File scripts/test-native-postgres-recovery.ps1 `
  -ServerBinary target/debug/spl-server.exe `
  -FixtureBinary target/debug/examples/personal_live_bootstrap.exe `
  -ClientCoreBinary '<absolute Client Core test executable>'
```

The Client registers and admits two independent Devices through the public HTTPS endpoint.
Team creation stays disabled. The first Device uses the ordinary Personal Add host intent and
the second Device observes the Host and default Login through its inventory subscription.
The Client Core test first cuts the second Device's loopback network route with both stores
open. The online Device's write reaches the service and the disconnected Device saves its own
Host locally. Both inventories catch up after restoring that Device's route. The controller
then stops only its Scoplen process. The first Device saves another Host offline and retains
its queued writes. After starting the same deployment, the second Device receives that Host.
The controller verifies that the original PostgreSQL container
stayed running and that the endpoint negotiated TLS 1.3 and `h2` with the fixture CA before
and after restarting Scoplen. Trust applies to the test processes alone.

Add `-VerifyPostgresTls` to the same command to verify the database connection before and
after restart and exercise the incorrect database hostname and CA cases.

The controller releases the PostgreSQL container and volume after each run. Successful runs
remove private temporary files and failed runs retain private diagnostics. Native desktop
windows, external certificates and external network reachability have separate acceptance.

## Browser Account preparation

Before starting the prepared server, place the production console's built assets in the
fixture's `unused-console` directory and set `[organizations] allow_creation = true` in
its private `server.toml`. Keep its listener, TLS and data paths unchanged. This lets browser
acceptance create the team itself through the public API, independently of fixture preparation.

Against that running owned server, execute once:

```text
personal_live_bootstrap prepare-browser-accounts <fixture-directory> --server-pid <owned-server-pid>
```

It uses public password registration for two independent Accounts and publishes
`browser-accounts.json` only after both registrations and both private password files are
confirmed. The descriptor contains the trusted origin, absolute CA/config paths, the controller's
server process id, `owner_username`, `member_username`, `owner_password_file` and
`member_password_file`, plus `disposable: true`. Password files contain exact UTF-8 bytes with
no newline. Stdout gives only the result and descriptor path. Protect all three files and never
print or commit their contents.

This descriptor contains no team or asset ids: the browser must create those through the shipped
console. It does not claim browser login or team acceptance succeeded. The command exclusively
creates `browser-accounts.started` before its first request; after any failure, abandon the
owned fixture instead of repeating a possibly committed registration. These Accounts and
their initial Devices share the fixture's disposable lifecycle.

### Hosted certificate checks with the original Device

For the combined airily.io and EvenRel acceptance run, add `--verify-governance`
to that command. The helper stays alive and retains the Owner Device signing
key in memory. The controller must never copy that key into the browser or Cloud.
Register the Host permission in the disposable customer catalog before creating
its Space. Configure the exact login issuer and the decision endpoint separately
in the native Server trust policy.

Wait for `governance-accounts.passed` before reading the Account descriptor.
For each row below, exclusively create an empty regular file named
`governance-<phase>.run` in the new private fixture directory after the stated
action. Wait for `governance-<phase>.passed` containing exactly `passed\n`
before proceeding. The helper discovers the Owner's single Organization over
HTTPS and creates its own User CA and Host.

| Phase | Controller action | Expected Device result |
| --- | --- | --- |
| `enabled` | Activate governance and grant the human permission before linking | New issuance denied |
| `proved` | Confirm the native link and complete proof for the registered Device | Valid Host certificate and identical receipt on replay. A temporary Cedar forbid blocks new issuance and recovery until removed |
| `withdrawn` | Withdraw the human certificate grant only | Original receipt and new issuance both denied |
| `restored` | Grant the same permission again | Original certificate returned unchanged |
| `offline` | Stop the customer issuer, leaving its HTTPS ingress up | Both governed operations return retryable 503 with no change. An independent native team and Personal sync still work |
| `unlinked` | Remove the personal link, restart the issuer and verify its identity | Both operations return 403 |

Require `governance-cedar.passed` with `proved` and `governance-native.passed`
with `offline`. The latter check creates a separate Organization under the
same Account, issues and recovers an SSH certificate and verifies a signed,
encrypted Personal Host through upload, download and local decryption.
Require a successful process exit as well as the last acknowledgement.
The controller has eight minutes from Account preparation to complete the
sequence. Discard the fixture on interruption. No certificate or private key
crosses the checkpoint files.

To check the effect on SSH, also pass `--governance-ssh-image <image-id>`
with the complete lowercase SHA-256 ID of the trusted local OpenSSH probe
image. The helper runs it with pulls disabled and no external network.
Only public certificate material and probe markers are mounted. A fresh
SSH subject key is piped into the container and held on a memory filesystem.
The Account and Device secrets stay in the native process. The `proved`
phase now waits for an established SSH connection. Withdraw the grant
promptly, within the probe's 30-second window. Require
`governance-ssh.passed` alongside `governance-withdrawn.passed` before
restoring the grant. The original authenticated CA snapshot is empty.
Withdrawing the EvenRel permission does not add the existing serial to that
list. The already-issued valid certificate permits established SSH, new SSH
and SFTP.

At `unlinked` the SSH variant also checks the last active Owner conflict,
invites the second disposable Account and promotes it to Owner. That Owner
suspends the first. The suspended member's Device must lose access to the
governed CA snapshot while retaining the independent Organization's original
certificate receipt and encrypted Personal Host. The second Device downloads a KRL containing the certificate's
serial. The helper restores the first Owner, checks that the snapshot is
unchanged and returns the second membership to Member. The test host accepts
fresh SSH and SFTP with its previous list. It then installs the downloaded
list under `RevokedKeys` and rejects both fresh connections while the original
SSH transport still runs a command. Require `governance-krl.passed` and
successful helper exit. Host-agent distribution and Gateway sessions are
separate checks.

## Ordinary native password-change HTTPS acceptance

Build the server and example from the same current checkout. Prepare a new private fixture
with Account registration enabled and complete `bootstrap` above. Run once, independently
with SQLite and a new owned PostgreSQL database:

```text
personal_live_bootstrap verify-password-change <fixture-directory>
```

This terminal-driven consumer uses verified TLS 1.3 and HTTP/2, genuine public password
registration, an independently admitted second Device and an encrypted Personal Host. A fresh
old-password login and proofs from the original current Device authorize an ordinary change.
The consumer opens the new wrapper locally and binds every receipt field to the original
payload and Account signature. It compares the complete before/after bootstrap, including
the exact signed K-4 bundle/revision, both roots, certificates/wraps, recovery material and
Personal epochs; only password salt, wrapper and credential generation may differ.

The old password and outstanding native and browser attempts from its prior salt receive the
exact common 401 denial, and a stale prior-generation capability receives its checked conflict.
The old browser family first completes a genuine refresh and profile read before the change;
its rotated current access and refresh credentials then fail after the change. Both original
Devices retain authentication, existing refresh families and reads of the same signed,
encrypted Host at the same sequence. A fresh third Device uses the new password and ordinary
admission, authentication, refresh and decryption to read that Host. A fresh browser login
with the new password reads the same Account profile. A second ordinary change leaves the first operation's exact historical
confirmation unchanged.

`password-change-check.started` is created exclusively before the first request. The complete
flow has a four-minute deadline, with each HTTPS request bounded to fifteen seconds. The
consumer respects shared password cooldowns between denials and waits for the initial
sixty-second username window to pass before the final login. After
any failure or interruption, abandon the fixture; no business operation is replayed. Only
complete success writes `password-change-acceptance.json` with exactly these fields:

```json
{"password_change_native_https_verified":true,"password_change_browser_generation_verified":true,"password_change_historical_receipt_verified":true}
```

No password, key, token, cookie or response body is printed or exported. The caller owns the
service/database lifecycle, private diagnostics and exact resource cleanup. Required-audit
rollback, authenticated non-successor/reused-operation conflicts, inexact/missing receipts and
lost PostgreSQL COMMIT acknowledgements have separate HTTP/store regressions; this HTTPS
consumer does not inject them or claim native pending-store/restart recovery, rendered
Settings interaction, Account suspension, password recovery or root/ARK rotation.

## Organization audit acceptance

Build the server and example from the same current checkout. Prepare a fresh fixture with
only the default `api` role, enable `[organizations] allow_creation = true` in its private
`server.toml` before startup, and complete `bootstrap` as above. Run once:

```text
personal_live_bootstrap verify-audit <fixture-directory>
```

Run this flow independently with SQLite and a new owned PostgreSQL database. It registers two
password Accounts through public HTTPS, authenticates and refreshes their genuine Devices,
and signs into independent Account-browser families with separately generated proof keys.
Each Account creates a team; a named invitation and browser acceptance establish the second
Account's membership in the first team. All business mutations use public APIs, without SQL
identity seeds, forged tokens or direct audit inserts.

The check exercises both audit GET routes with both credential profiles. Owner and Security
auditor can read; Member, Administrator and Approver receive no implicit permit. Original
credentials remain in use across role changes, an explicit Account policy permit, policy
disable/enable, membership suspension/reactivation and removal. A custom permit never bypasses
current membership or tenant isolation. The other Account's independent team stays usable.
Foreign, absent and inactive-member reads return the common bounded 404 problem.

Real team creation/name, invitation, member, Host and policy mutations produce the history.
The consumer checks recorded Device and browser-family attribution, including the same browser
family across a real refresh and the accepting Account's retained actor after member removal.
It compares every filter dimension, both time boundaries and the complete AND combination
against captured history. Small pages exercise descending cursor continuation and exact
sequence/hash relationships; Device/browser and subsequent reads must preserve the same
immutable projections. Bodies and headers use a dedicated reader: Page 1 MiB, Verification
and problems 4 KiB, with request binding, no-store/no-cache, request id, no ETag and no cookie
changes. The pre-existing bootstrap and Account readers retain their original bounds.

Genesis, a later range with its immediate predecessor, and adjacent range joining are checked
against those captured hashes. The API-only fixture deliberately has no checkpoint worker:
successful results must honestly identify the whole selected interval as uncheckpointed.
This flow does not establish checkpoint signatures, corruption/large-byte boundaries, original
database-byte preservation, legacy scope upgrades, CA/KRL behavior, restart/backup recovery or
rendered Console acceptance. Those require their independent suites; no synthetic historical
attribution substitutes for genuine producers here.

`audit-check.started` is created exclusively before the first request. Any failure abandons
the fixture rather than retrying possibly committed mutations. Only complete success writes
`audit-acceptance.json` with exactly these content-free fields, all `true`:

```json
{"audit_device_browser_https_verified":true,"audit_current_authority_verified":true,"audit_filter_pagination_verified":true,"audit_unsigned_ranges_verified":true}
```

No Account password, Device/browser key, access token, refresh cookie or event body is printed
or exported. The command does not start/stop services, create/drop databases, install system
trust roots or change the original integration descriptor. Its caller retains responsibility
for the existing private diagnostics and exact owned-resource cleanup.

## Named-member Host Grant HTTPS acceptance

Build the server and example from the same current checkout. Prepare a new private fixture
with only the default `api` role, set `[organizations] allow_creation = true` before startup,
and complete `bootstrap`. Against the running owned server, execute once:

```text
personal_live_bootstrap verify-grants <fixture-directory>
```

Run independently on SQLite and a new disposable PostgreSQL database. Three random password
Accounts register through public HTTPS and authenticate/refresh genuine Devices; separate
Account-browser families use independently generated proof keys. Two teams, named invitations,
Host/HostGroup inventory, visibility policies and local user CAs are created through public APIs.
The driver does not seed SQL, forge tokens, reset admission debt or retry mutations. Its twenty
certificate requests and bounded per-Account management attempts retain production rate limits.

The first member can independently read a Host but initially cannot connect. Browser Grant
management enables Device certificate issuance. The consumer verifies the subject, signature,
exact trusted CA, Account/Device key id, scoped principals, current validity and effective
expiry: a ten-minute Grant, the later of two
applicable Grants, and the earliest cap across two Hosts. Host Grants deny HostGroup issuance.
Exact certificate confirmation retains original bytes. Ordinary policy permission retains
the normal thirty-minute lifetime while finite Grants remain active; an explicit forbid
also denies receipt confirmation. Those test policies are then removed before checking
that Grant withdrawal denies issuance.

Device and browser Grant reads agree, including ascending cursor pagination. Browser refresh
preserves creation-receipt ownership; another login family cannot confirm it. Replacement,
equal-field no-op, stale ETags, current authority before protected preconditions, withdrawal
and historical creation confirmation are checked. Confirmation after withdrawal preserves
the original response while current GET/list remain absent and issuance is denied.

The second team checks future, expired, nonexpiring and replaced finite intervals, exact
remote-user denial, foreign reads/references and cross-team used-id rejection. After removing
the independent policy reference, current, future and expired unwithdrawn Grants each block
Host deletion; withdrawal permits deletion and historical confirmation cannot restore it.
Membership suspension and removal withdraw Grants. Restore does not revive them; a fresh
Grant is required. Original Device credentials remain in use throughout, and both independent
encrypted Personal Host uploads still verify and decrypt after these team transitions.

`grants-check.started` is created exclusively before the first request. Any failure or
interruption abandons the fixture rather than repeating possibly committed business. The
complete flow has a six-minute deadline; each HTTPS request retains its fifteen-second bound.
Only full success creates `grants-acceptance.json` with exactly these content-free fields:

```json
{"grant_device_browser_https_verified":true,"grant_certificate_expiry_verified":true,"grant_lifecycle_tenant_verified":true,"grant_personal_sync_preserved":true}
```

No password, private key, token, cookie, identifier or certificate is exported by this check.
The command neither starts/stops services nor changes the original consumer descriptor.
This is HTTPS evidence only: an independent existing client must still complete actual SSH
and binary SFTP against an owned target. Rendered/native interaction, immediate withdrawal
of disclosed certificates, existing-session termination and the complete integration gate
remain independent acceptance work.

## Independent Grant client handoff

Use a separate fresh HTTPS fixture on each database, with team creation enabled and
`bootstrap` completed as above. The independent client controller first supplies its existing
owned OpenSSH descriptor with exactly `disposable`, `container`, `owner` and `port`. Start one
long-lived producer against that running fixture:

```text
personal_live_bootstrap prepare-grant-client <fixture-directory> --openssh-descriptor <owned-openssh-descriptor>
```

Before registering Accounts or creating assets, the producer inspects the existing
`scoplen-team-ssh-*` container. It requires a UUID ownership value matching the
`com.scoplen.fixture` label, running state and exactly one `2222/tcp` binding at
`127.0.0.1:<descriptor.port>`. It neither creates nor configures an SSH target. Inspection has
a fifteen-second deadline, captures bounded output and does not print it.

Two random password Accounts register through public HTTPS and sign in as genuine
Account-browser families. Through public APIs the producer creates one team, named Member
invitation, local user CA, loopback Host and Login. CA setup uses the owner's genuinely
authenticated Device, as required by that endpoint; team assets and Grants use browser
authority. The Login uses `smoke`, direct
route `0` and the Host's `default_profile`. One view policy permits the member to read both
Host and Login. No ordinary connect policy is created and no certificate is pre-issued.
The prepared Host and Login are read back unchanged through the member's browser session.

The producer keeps its owner browser credentials in memory and publishes three phases using
the same Account/team/Host/Login/CA identities:

| Phase | Descriptor | Required independent result |
| --- | --- | --- |
| Before any Grant | `grant-client-before.json` | `issuance_denied`, explicit null cutoff |
| Finite Grant active | `grant-client-active.json` | `ssh_sftp`, cutoff exactly ten minutes after Grant creation time |
| Grant withdrawn | `grant-client-withdrawn.json` | `issuance_denied`, explicit null cutoff |

Every private descriptor is at most 8,192 bytes and has exactly these twelve fields:
`disposable`, `origin`, `ca_certificate`, `organization_id`, `host_id`, `profile_id`,
`owner_username`, `owner_password_file`, `member_username`, `member_password_file`,
`expected_outcome` and `certificate_not_after`. `disposable` is true; the origin retains the
prepared trusted loopback HTTPS boundary. CA and password paths are absolute. Password files
contain only the generated password bytes, without a newline. The active cutoff is a finite
whole Unix second; both denial phases contain explicit JSON null.

For each phase, the controller waits for `grant-client-<phase>.ready` containing `ready\n`
before reading the corresponding complete descriptor. It runs the existing independent
consumer once with a cold Store and a new Device. Denial must be the expected permission
failure; network, storage or fixture errors fail the check. Active success requires actual
SSH and binary SFTP plus inspection of the resulting cached certificate against the supplied
cutoff. The client performs normal Host-key review, target validation and automatic issuance;
it does not repair team assets, policies, Grants or the CA.

Only after that consumer reports one passed and zero failed checks with exit status zero may
the controller publish `grant-client-<phase>.complete` with exactly `passed\n`. Exclusively
create a new private sibling temporary file, write those exact bytes, flush them to storage
and close the writer. Then atomically move that closed file to the absent completion path
in the same directory without replacement. An existing completion path must fail publication.
On Windows, publishing the final path while its exclusive writer is still open can make the
producer's read fail with a sharing violation; retain that failed fixture and use a new one.
The producer waits at most four minutes for each signal, refreshes its browser family before
creating or withdrawing the Grant, and advances only on the exact signal. The entire producer
has a fifteen-minute deadline. Its descriptors, ready markers, passwords and
`grant-client.started` marker are created exclusively. Any failure or interruption abandons
the fixture; never replay it or overwrite its files. No credential, identifier or certificate
is printed, and completion does not claim rendered/native acceptance or completion of the
integration gate. The caller owns all services, private diagnostics and exact resource cleanup.

## CSV and Direct OpenSSH inventory import acceptance

Build the server and example from the same checkout. Prepare a fresh private HTTPS fixture,
enable Account registration and team creation, and complete `bootstrap`. Run independently
with SQLite and a new owned PostgreSQL database:

```text
personal_live_bootstrap verify-inventory-import <fixture-directory>
personal_live_bootstrap verify-inventory-import <another-new-fixture-directory> --source openssh
```

Both import commands accept only `--source csv|openssh`; omission means `csv`. Run each
source/database combination in a new fixture. These are acceptance procedures, not evidence
that a particular checkout has been compiled or the flow has passed.

The command uses public registration, genuine Device authentication and independently keyed
Account-browser login. In CSV mode the published Rust parser prepares two rows with the same
name and endpoint, an omitted Login name and the default port. In OpenSSH mode the published
Rust preparer receives this synthetic source, with port 2203 for the HTTPS check or the owned
SSH target's port for the independent client handoff:

```text
User smoke
Port <fixture-port>
Host Mixed
 HostName 127.0.0.1
Host Blocked
 ProxyJump none
```

The helper checks the complete ordered preview: candidate 1 is Ready with the exact `Mixed`,
`127.0.0.1`, port and `smoke` fields; candidate 2 is Blocked with `unsupported_option` on
physical line 6. Only the explicitly selected Ready candidate gets new Host/Login ids. Its
Login name is omitted. The source, blocked candidate, proxy/identity/command/trust settings
are never part of the typed HTTP request. No user or system SSH configuration is inspected.

Both credential profiles submit
typed batches and read every final Host/default-Login pair without repairing it. Complete
Organization views must contain the exact K-1 fields, real writer origins and contiguous
Host-then-Login sequences. Every batch adds exactly one view revision and one attributable
`organization.inventory_created` audit event per object. The final view is acknowledged.

Original Device confirmation and same-family browser confirmation after real refresh preserve
the exact original response without another sequence, object, revision or audit. Changed
payloads, used ids under a different key, another writer or browser family, malformed later
rows and foreign-team access must preserve the captured public state. OpenSSH mode also
creates a real current `manage_inventory` forbid through the public policy API. Both original
Device/browser writers must receive `403 policy.denied` for a fresh request and their exact
original confirmation, without any partial public inventory or Audit change. Disabling that
same policy through its current ETag restores original confirmation without another mutation.

The command waits a real 61-second admission window between Device and browser phases;
OpenSSH mode waits another before the policy checks. It neither alters admission state nor
retries rejected writes automatically. Each HTTPS request has a fifteen-second deadline and
the whole check has a five-minute deadline. Exclusive markers prevent repeating the chosen
source's possibly committed attempt:

| Source | Started marker | Complete-success record |
| --- | --- | --- |
| CSV | `inventory-import-check.started` | `inventory-import-acceptance.json` |
| OpenSSH | `openssh-import-check.started` | `openssh-import-acceptance.json` |

A started marker records only that an attempt began. Any failure or interruption requires a
new fixture; it writes no success record and must not be retried with either source. Only
complete OpenSSH HTTPS success writes these exact content-free claims, all `true`:

```json
{"openssh_import_device_browser_https_verified":true,"openssh_import_original_confirmation_verified":true,"openssh_import_current_policy_verified":true,"openssh_import_tenant_view_audit_verified":true}
```

No credential or identifier is printed or exported by this check.

For independent SSH and binary SFTP, use another fresh fixture and the existing owned
OpenSSH descriptor and three-phase Grant consumer procedure above, selecting:

```text
personal_live_bootstrap prepare-inventory-import-client <fixture-directory> --openssh-descriptor <private-owned-target.json>
personal_live_bootstrap prepare-inventory-import-client <another-new-fixture-directory> --openssh-descriptor <another-private-owned-target.json> --source openssh
```

This variant imports the target and its default Login in one public POST instead of creating
and repairing the pair with separate writes. It verifies both current Resources before
granting the member independent view authority. The descriptors, ready/completion markers,
finite Grant and withdrawal phases are exactly the existing Grant handoff. Both source modes
use the same twelve descriptor fields above, with no source field or additional identities:
`before` and `withdrawn` require `issuance_denied` and explicit null cutoffs; `active` requires
`ssh_sftp` and the original finite Grant cutoff. `grant-client.started` means only an attempt
began; each `grant-client-<phase>.ready` means its complete descriptor can be read. Only the
independent consumer's exact `passed\n` completion signal advances that phase. The independent
consumer owns its login, Device admission, Organization pull/ACK, automatic certificate
issuance, Host-key review, SSH command and binary SFTP. The producer does not claim those
checks succeeded until the consumer supplies its exact completion signals. Storage fault
injection, lost PostgreSQL COMMIT acknowledgement and rendered interaction retain their
separate acceptance boundaries. A successful HTTPS record alone does not establish client
view/ACK, certificate/SSH/SFTP, packaged Console WASM, rendered keyboard/focus/responsive or
native-platform interaction. Those results need their own actual consumer evidence on each
database; the helper never repairs the imported pair to obtain success.

## Access-request HTTPS failure acceptance

Build the server and example from the same checkout. Prepare a new private fixture with only
the `api` role, enable Account registration and team creation before startup, and complete
`bootstrap`. Run independently with SQLite and a new owned PostgreSQL database:

```text
personal_live_bootstrap verify-requests <fixture-directory>
```

The command reuses the verified TLS 1.3/HTTP/2 consumer and genuine public registration,
Device authentication/refresh, independent Account-browser proof keys and refresh. Two random
password Accounts retain their original credentials across current team transitions. They
create separate teams; a named invitation establishes the requester's original Membership.
The named member receives ordinary single-Host View and RequestAccess rules, with no connect
permit or independently created Grant. There are no database seeds, time changes, forged
tokens, admission resets, service controllers or SSH target changes in this command.

Both Device and browser profiles exercise check, create, own/routed paginated reads, explicit
deny/cancel/approve and original confirmation. Checks, failed operations and confirmations
must leave the public audit timeline, current Grant list and sync view revision unchanged.
Deny/cancel each add exactly one attributable request event without a Grant or view change;
approval adds the original finite Grant and attributable request/Grant pair with one revision.
The exact reason bytes, original Account/Membership/Host/user and approved interval are bound
through the published codecs. Missing/weak/stale preconditions, self-approval even for Owner,
changed payload/If-Match and another Device/browser profile or browser family cannot replace
the original writer or operation. Browser refresh retains its original receipt ownership.
Production admission allows ten attempts per operation and Account per 60-second window;
Device and browser writers for the same Account share that budget. Each profile uses three
Owner decision phases with explicit real 61-second waits between them:

| Phase | Owner decision attempts | Checks |
| --- | --- | --- |
| Preconditions and routing | 8 | Self-approval, three preconditions, deny and confirmation, routing and visibility |
| Eligibility and exact approval | 8 | Three requester eligibility denials, approve and confirmation, other writer, changed decision and original If-Match |
| Withdrawn history | 3 | Original confirmation, current-routing refusal, restored-routing confirmation |

The two profiles also retain a real 61-second wait between them. All five waits consume real
time; production limits are unchanged, and a rejected business operation is never retried.

Public policy changes independently remove approve routing, approver Host visibility,
request permission and requester Host visibility. Existing credentials observe those current
changes; requester suspension/reactivation is also checked before a decision. Own opaque
history and cancellation remain available after requester Host visibility is removed.
Historical approval confirmation requires current routing and never restores its withdrawn
Grant. A separate Host with no policy references proves pending-request deletion protection
and successful deletion after cancellation, while terminal history remains readable.

Absent and foreign requests/Hosts use the common bounded problem. The independent team's
Host remains readable and unchanged, and both Accounts' encrypted Personal Host uploads still
download and decrypt after the team transitions. This flow makes no certificate or SSH claim;
the independent client handoff below verifies those surfaces separately.

The Resource codec checks the exact fractional-second 24-hour deadline on received HTTPS
responses. That fixed deadline is not accelerated or waited out here. Post-deadline denial
while the worker is stopped, bounded expiry and shutdown remain the separate storage/worker
evidence until independently observed over HTTPS. Missing coarse
scopes retain the route-test evidence; this helper does not manufacture a reduced-scope token.
It also does not establish response-loss injection, rendered/native interaction or the full
cross-repository integration gate.

`requests-check.started` is created exclusively before the first request. The complete flow
has a twelve-minute deadline; each HTTPS request retains its fifteen-second bound. Any failure
or interruption abandons the fixture rather than replaying potentially committed business.
Only complete success writes `requests-acceptance.json` with exactly these content-free fields:

```json
{"request_device_browser_https_verified":true,"request_current_routing_tenant_verified":true,"request_original_confirmation_verified":true,"request_personal_sync_preserved":true}
```

No Account password, key, token, cookie, request reason or response body is exported or printed.
The caller owns service/database lifecycle, private diagnostics and exact resource cleanup.

## Focused two-Organization tenant isolation acceptance

Build the server and example from the same checkout. Prepare a fresh fixture with Account
registration and team creation enabled, complete `bootstrap`, and run independently against
SQLite and a new disposable PostgreSQL database:

```text
personal_live_bootstrap verify-tenant-isolation <fixture-directory>
```

This consumer registers two independent Accounts, creates one Organization for each, and
creates one Host in each Organization through the public HTTPS API. A broad custom
`view_inventory` permit for one Host cannot cross the durable Organization boundary:
foreign and absent Host reads use the same `organization.not_found` response. A named
invitation then grants the second Account view access to the first Host, and the complete
Organization sync view is checked against its current `view_revision`. A policy-only change
invalidates the old revision with `sync.view_changed`; the refreshed view is the only accepted
continuation. View permission remains separate from `connect`, so certificate issuance is
still denied without a connect rule. A Grant that names a Membership from the other
Organization is rejected before mutation.

Removing the invited Membership withdraws only the first Organization: its inventory and
previous sync view return the bounded not-found boundary, while the second Account's own
Organization and encrypted Personal Host continue to work. The verifier writes no Account,
token, key, cookie, Host or response data. Success writes only this content-free receipt:

```json
{"tenant_foreign_absent_inventory_verified":true,"tenant_custom_policy_boundary_verified":true,"tenant_view_revision_verified":true,"tenant_view_connect_separation_verified":true,"tenant_foreign_reference_verified":true,"tenant_membership_removal_verified":true,"tenant_personal_sync_preserved":true}
```

`tenant-isolation-check.started` is created before the first request. On any failure or
interruption, abandon the fixture instead of replaying a potentially committed operation;
the caller owns the service, database, private diagnostics and cleanup. This is the focused
foreign/absent inventory, view-revision and membership-loss slice; the broader D-126 matrix
still tracks old receipts, cross-tenant continuations, worker/cache delivery and complete
request-to-SSH acceptance separately.

## Access-request response-loss HTTPS acceptance

Use another new private API-only fixture on each database, with Account registration and team
creation enabled, then complete `bootstrap` from the same server/example checkout:

```text
personal_live_bootstrap verify-request-response-loss <fixture-directory>
```

This independent subflow reuses the genuine password Accounts, enrolled Devices, Account-browser
families, ordinary View/RequestAccess rules, verified TLS 1.3/HTTP/2, public audit/Grant/view
snapshots and encrypted Personal continuity from `verify-requests`. It deliberately discards
each create, approval and cancellation response before inspecting its status, headers or body.
This uses the existing consumer-side response-loss helper, with no production hook or altered
clock, scope, quota or authority.

A separate public GET observes the current Resource and binds its exact input and transition;
that read is not confirmation of the original operation. Explicit confirmation retains the
original writer, Idempotency-Key, payload and If-Match, and checks the returned original
Resource against the observed bytes; the lost response itself was never captured. Confirmation
must leave the independently observed audit, Grants and view unchanged. An approval has
exactly one finite Grant and its two attributable events. Cancellation adds one event without
a Grant/view change. Create confirmation after approval or cancellation still returns the
original pending Resource without rewriting the terminal current state.

A new key for an existing create id must conflict with `409 organization.conflict`. For a
decision or cancellation, a new key and the unchanged original If-Match must fail with
`412 organization.precondition_failed` because that ETag is now stale. The original key with
another current Device/browser writer of the same Account must return
`409 organization.conflict`. None may change the observed effects or substitute a new ETag.

Each Device/browser profile uses seven create, four decision and four cancellation attempts
for the respective Account. A real 61-second admission-window wait separates profiles;
production limits remain unchanged. There is no business retry after a failed/ambiguous check:
abandon the fixture instead. Only the deliberately retained original operation is explicitly
confirmed. The command keeps the existing twelve-minute overall and fifteen-second HTTPS bounds.

Exclusive `request-response-loss-check.started` creation prevents repeating the command on the
same fixture. Only complete success writes `request-response-loss-acceptance.json` with four
fixed, content-free fields, without any retained identity or receipt collection:

```json
{"request_device_browser_response_loss_verified":true,"request_original_confirmation_verified":true,"request_single_transition_effects_verified":true,"request_personal_sync_preserved":true}
```

This observes consumer delivery loss after a response becomes available; it does not inject
an unacknowledged database COMMIT or pre-response transport loss. The fixed 24-hour pending
deadline and reduced-scope upgrade checks remain separate. Current public login/refresh has
no requested-scope input; this command creates no artificial narrower credential. It makes
no certificate, SSH, rendered/native or complete integration-gate claim.

## Independent access-request client handoff

Build the production server and example from the same current checkout. Prepare another new
private HTTPS fixture on each database, enable Account registration and team creation before
startup, and complete `bootstrap`. Use a new empty database and fresh owned OpenSSH target;
never reuse a previous attempt's Accounts, markers or descriptors. The OpenSSH descriptor and
ownership inspection use the same exact four-field profile as the Grant handoff above.
Against that running fixture, start the long-lived producer once:

```text
personal_live_bootstrap prepare-request-client <fixture-directory> --openssh-descriptor <owned-openssh-descriptor>
```

This is a terminal-driven public HTTPS and independent client-core/SSH acceptance flow. It
does not launch a desktop window or browser. The caller owns service startup, target setup,
private diagnostics and cleanup. The producer only inspects the existing owned target; it
neither starts nor configures it, installs system trust, nor opens the database.

The producer reuses genuine independent Owner/Member password registration, Device
authentication, browser families, named invitation, local user CA and visible Host/Login
preparation. The Login retains the exact `smoke` username, direct route `0` and Host default
profile. The Member receives only View for that Host/Login and the ordinary single-Host
RequestAccess rule. There is no connect policy, Grant or pre-issued SSH certificate. Public
Grant listing must confirm the initial empty set before any client phase is published.

Each private descriptor preserves all twelve original Grant descriptor fields unchanged and
adds exactly `request_id`, `request_duration_seconds` and `request_reason`, for fifteen fields
in total and the same complete 8,192-byte bound. The requested duration is 600 seconds; the
consumer must use the exact descriptor reason without normalization. `request_id` is explicit
null in `before`, then the same original canonical UUIDv7 in `active` and `withdrawn`.

| Phase | Descriptor | Required independent result |
| --- | --- | --- |
| Before application/approval | `request-client-before.json` | Definite team connect denial, exact-input check and explicit creation of the pending request; `issuance_denied` with null cutoff |
| Original request approved | `request-client-active.json` | Refresh the original request and explicitly connect; `ssh_sftp` with the actual approval-created Grant's finite cutoff |
| Approval-created Grant withdrawn | `request-client-withdrawn.json` | Original request history remains approved, but cold-Store/new-Device certificate issuance is denied; `issuance_denied` with null cutoff |

Wait for `request-client-<phase>.ready` containing exactly `ready\n` before reading the
corresponding descriptor. Run the independent consumer once per phase with its cold Store
and new Device, retaining the common Account/team/Host/Login/request identity. The consumer
owns request creation and normal certificate acquisition, Host-key review, actual SSH and
binary SFTP. It must not create or repair a Grant, asset, policy or CA, substitute a Login/user,
pre-issue a certificate, or treat historical approval as present authority.

The consumer itself exclusively creates `request-client-<phase>.complete`. Its contents are
one compact UTF-8 JSON object followed by exactly one LF, with these exact fields:

| Phase | Completion fields and values |
| --- | --- |
| `before` | `request_id`: actual canonical UUIDv7; `host_id`: descriptor Host; `remote_user`: `"smoke"`; `duration_seconds`: 600; `status`: `"pending"` |
| `active` | `request_id`: original request; `status`: `"approved"`; `ssh_sftp`: true |
| `withdrawn` | `request_id`: original request; `status`: `"approved"`; `issuance_denied`: true |

There is no reason field in completion evidence and no separate `.complete.json` file.
Unknown, duplicate or missing fields, changed identities/input, wrong statuses and false
evidence fail the handoff. The producer waits for the final LF before decoding a possibly
partial write. The controller must independently confirm exactly one passed consumer check,
zero failed/ignored checks and exit status zero; it must never synthesize, replace or overwrite
the consumer's completion file. The existing Grant mode still uses its original twelve-field
descriptors and controller-created `passed\n` completion signal.

After `before`, the producer refreshes its genuine Owner browser family, lists the currently
routed approvals and GETs the original request. It requires exactly one pending request with
the original Member Account/Membership and exact Host, username, duration and reason. Only
then does it explicitly approve through the public request decision API with the original
ETag and a fresh operation key. Approval itself must create the unique finite Grant; the
producer never separately creates one. A current public Grant read/list must match the
original Membership/Host/user and approved interval before the active cutoff is published.

After active SSH/SFTP completion, the producer refreshes again, reads that same current Grant
and withdraws it through the ordinary conditional Grant API. It confirms the request's
approved history is unchanged and the Grant set is empty before publishing `withdrawn`.
Previously disclosed certificates and existing SSH sessions are not claimed to terminate.

Each phase has a four-minute deadline and the complete producer a fifteen-minute deadline.
Descriptors, ready markers, generated password files and `request-client.started` are created
exclusively. Any failure, interruption or unknown business outcome abandons this entire
fixture; never automatically replay mutations, replace an operation key/ETag, overwrite
handoff material or reuse the same Accounts. Retain failure evidence privately. Success does
not establish rendered/native interaction, the wider request failure matrix or the complete
integration gate; those require their separate checks.

## Independent Team Snippet client handoff

Build the production server and example from the same reviewed checkout. Use another new
private SQLite or PostgreSQL HTTPS fixture, enable Account registration and team creation
before startup, and complete `bootstrap`. Supply a fresh, already-running owned OpenSSH
target with the same four-field disposable ownership descriptor used above. Start the
producer once:

```text
personal_live_bootstrap prepare-snippet-client <fixture-directory> --openssh-descriptor <owned-openssh-descriptor>
```

This terminal-driven helper does not start services, open a browser or desktop window,
modify the SSH target or read its database. The controller owns service lifecycle,
independent binary verification, private evidence and cleanup. Never reuse an earlier
successful, failed or interrupted fixture.

Before `published.ready`, the producer exclusively writes and closes the separate
`snippet-client-ssh-setup.json`, bounded to 8,192 bytes. Its exact public setup fields are
`disposable`, `origin`, `container`, `owner`, `port`, `organization_id`, `host_id`,
`remote_user`, `ca_id`, `ca_public_key`, `ca_fingerprint` and `principal`. They bind the
reinspected owned container/label/loopback port to the already-published Host and the
Owner Device's current typed public CA read. The principal is exactly
`spl:<organization-id>:h:<host-id>:smoke`. After observing `snippet-client-published.ready`,
the controller checks that ownership/binding, installs this public CA and principal through
its existing owned OpenSSH fixture trust/principal files, and only then starts the native
consumer. The consumer receives only the sixteen-field Member descriptor; neither owner
credentials nor SSH provisioning authority are supplied to it. This setup file is not a
seventh execution phase and the producer never configures the target itself.

The producer publicly registers independent Owner/Member Accounts, invites the Member,
prepares a genuine browser family, user CA and visible Host/default Login, and creates an
ordinary finite connect Grant separately from the Snippet View rule. It establishes a
two-way encrypted Personal Host exchange on the Member Account using an independently
admitted Device. Another Account's team, Host, complete view and audit remain unchanged.

The same genuine Owner browser family creates exactly two Snippets in the target team:
an executable Text/Integer/Choice definition and a separate Secret definition without any
stored default. All typed fields, defaults, choices, tags and folder are retained. The
executable's variables are `message`, `count` and `color`; ordinary runtime inputs are
`native value`, `42` and `green`. The producer never executes a command or requests a
secret value. Its one-line template prints a marker as a standalone complete output line,
using two separate `printf` arguments so the complete marker cannot appear in PTY input
echo. A second output line includes the three ordinary inputs; replacement adds a literal
`replaced` suffix to that second line.

The first create deliberately discards its HTTPS reply before inspecting status, headers
or body. It retains the original origin, Account/browser family, route, id, operation key
and typed payload, refreshes that same family and explicitly confirms that original
request. A further refreshed confirmation preserves the response bytes, ETag, sequence,
revision and single success audit. Another login family and the Owner's actual Device
cannot use the original browser receipt. Missing/stale preconditions and an equal-value
PUT are also checked without a partial or duplicate mutation.

The generated existing type-7 View rule exposes both Snippets to the Member. An independent
Member Device reads the complete current public Organization view, decodes the same K-1
ids and fields, checks every field origin against the real browser-family UUID in the
Owner's public audit, and ACKs that exact revision/cursor. The descriptor's family value
alone is not this origin evidence. Browser list/get pagination and hidden-team reads use
the existing typed Resource, Page and same-not-found boundaries.

Each descriptor is strict JSON, including its final LF at most 8,192 bytes, with exactly:
`disposable`, `phase`, `origin`, `ca_certificate`, `member_username`,
`member_password_file`, `organization_id`, `host_id`, `profile_id`, `snippet_id`,
`secret_snippet_id`, `writer_family_id`, `fields`, `secret_fields`, `inputs` and
`output_marker`. Identity and marker fields stay fixed; executable `fields` change only
at replacement. Secret fields never change. The descriptor includes no Device, vault,
revision, ACK, token, private key or raw password. The independently built consumer must
discover its actual Device and complete source/ACK through public Account/session/view
flows.

| Phase | Producer transition | Independent long-lived consumer check |
| --- | --- | --- |
| `published` | Both original browser-authored definitions become visible | Refresh the complete current view/ACK; review exact fields/inputs; send only the nonsecret definition |
| `replaced` | Conditional browser replacement changes the same executable id | Refuse the retained old preparation, then explicitly refresh/review the current definition |
| `view-withdrawn` | Disable that exact Snippet View policy | Reconcile unavailability and refuse retained preparation without redirected input |
| `restored` | Explicitly enable that same public policy | Obtain a fresh complete view/ACK and review before sending again |
| `membership-withdrawn` | Remove the Member through the public conditional membership API | Preserve the original Account store, session manager and transports; refuse retained preparation |
| `deleted` | Owner conditionally deletes both ids | Removed Member stays unavailable; the authorized Owner separately verifies deletion history and audit |

The producer checks Personal decryption and the unrelated team's complete state after
every phase. Owner reads after deletion verify original and replacement versions, real
family field/tombstone origins, exactly one deletion audit per id and live list/view
absence. Removed-member history reads return 404; they must never receive tombstones.
Suspension, scope ceilings, the 24-hour receipt boundary and changed-only notification
failure matrices retain their separate production HTTP evidence.

For each phase, wait for `snippet-client-<phase>.ready` containing exactly `ready\n` before
reading `snippet-client-<phase>.json`. Use one long-lived consumer with its real Account
store, original preparations, session manager and transports across all six phases. It
must not repair producer state, create another Snippet or replace a policy/Grant/CA.
The controller validates the independent consumer's bounded checkpoint before publishing
`snippet-client-<phase>.complete` with exactly `passed\n`. Publish completion by exclusive
sibling temporary-file creation, exact-byte write, flush, close, then a same-directory
nonoverwriting atomic publication. Partial signals, overwrites and inferred success are rejected.

Each phase has a four-minute deadline and the whole producer a thirty-minute deadline.
All phase files, the Member password file and `snippet-client.started` use absent-only
private creation. Failure abandons this fixture with private evidence retained; there is
no automatic mutation retry or ETag/key substitution. Producer completion alone establishes
no native execution acceptance. The controller also requires the whole independent
consumer to exit zero with exactly one passed check, and records library HTTPS delivery,
native preparation/real SSH and rendered interaction separately.

## Descriptor, privacy and failures

After confirmed Operator setup, login, logout, eligible terminal logout confirmation and
retired-route absence, the helper publishes `descriptor.json`, at most 8192 bytes, with exactly
`disposable: true`, `origin: "https://localhost:<port>"`, `operator_lifecycle_verified: true`,
and `ca_certificate` (an absolute PEM path). It contains no Account invitation or Device
registration entitlement. This consumer descriptor is unchanged by the separate Account check.
Keep the descriptor private.

For the production-container acceptance check, run `personal_live_bootstrap verify-account
<fixture-directory>` once against the same running server. It registers two independent random
password Accounts through D-128. Each authenticates its first Device and writes an encrypted
Host. A fresh independent Device obtains password options, derives its credential, verifies/decrypts the
complete signed bootstrap and completes public Device admission. It authenticates and refreshes,
opens its own ARK and vault-key wraps, and verifies/decrypts the existing Host. Its signed edit is
then verified/decrypted by the original Device after native refresh. Neither Device's private
key is supplied to the other, and all server state changes use public HTTPS APIs.

For each Account, the original Device also writes a schema-one shared password Credential
(kind `1`, binding `1`). The password is generated synthetic data held only in memory and inside
the encrypted Personal envelope. The independently admitted Device opens its own key wraps,
verifies the signature and decrypts the complete Credential, checking exact equality including
the original secret bytes. It changes the password and uploads a signed replacement; the
original Device verifies and decrypts the replacement with exact value equality. Both snapshots
also verify that the existing Host is unchanged. The other Account's genuine token-bound DPoP
requests to the Credential's vault snapshot and object-version routes must return
`404 sync.object_not_found`, unchanged and nonretryable, in both directions. No password,
object, key or token is printed or written to a receipt. With `--across-restart`, the Credential
exchange follows the controller's restart.

Run `personal_live_bootstrap verify-account <directory> --across-restart` for a
Personal-only endpoint with `[organizations] allow_creation = false`. In each of two Accounts,
the registering Device writes an encrypted Host. A second admitted Device verifies and
decrypts it. The service must reject an authenticated team creation with `403 policy.denied`.
Once the private file `personal-restart.ready` contains exactly `ready\n` (LF), restart the
same runtime with its existing storage and keys. Wait for pinned HTTPS readiness, then
atomically publish `personal-restart.resume` containing exactly `resume\n` (LF) in that
directory. The verifier must remain running. It waits up to 120 seconds and has a total
240-second deadline.

The retained Devices refresh with their original keys, verify and decrypt the pre-restart
Host, write a signed edit, and verify it from the original Device. Team creation must still
be denied. The Credential exchange then verifies new writes and cross-Account isolation.
After success the fixture writes `personal-restart-acceptance.json` with exactly
`{"personal_restart_existing_host_verified":true,"personal_restart_cross_device_write_verified":true,"personal_restart_team_creation_denied":true}`.
The controller records the actual stop and start independently. For a team-enabled endpoint,
use `--with-team --across-restart` with the existing `team-restart` handshake and receipt.

The command writes `account-check.started` exclusively before its first request. Only a complete
successful flow writes the separate `account-acceptance.json` containing exactly
`{"account_password_sync_verified":true,"account_credential_sync_verified":true,"account_credential_isolation_verified":true}`.
It never upgrades or edits `descriptor.json`.
A failed or interrupted check cannot be retried; discard the caller-owned fixture and its
database. Its random Account, encrypted objects and keys have the same disposable lifecycle;
no credential is printed or exported. This check does not establish native desktop restart
behavior, physical passkey interaction or complete deployment backup/restore.

The production file-TLS listener supports TLS 1.3 and HTTP/2. Bootstrap requires TLS 1.3
and HTTP/2, validates `localhost` against only this fixture CA, bounds response headers and
bodies, uses a 15-second request deadline, and never follows redirects. It does not disable
certificate verification or rely on system trust or HTTP proxy configuration.

`server.log` contains the one-time first-start setup link. Redirect both server streams inside
the private directory before startup. For another private stdout filename, use
`bootstrap <directory> --server-log <private-file>`. The helper accepts one exact-origin setup
line; it never prints setup links, tokens, cookies, private keys or response bodies.
Its software passkey and proof key exist only for this process and are not exported.

`bootstrap.started` is created exclusively before any API call. A failed, interrupted or
uncertain attempt publishes no usable descriptor and cannot be replayed. Discard its deployment
and prepare a fresh one, since setup/login/logout may already have committed and the ephemeral
passkey is gone. No automatic reissue, identity deletion, SQL repair or application-state rollback
occurs. A prepare failure removes only the newly created fixture directory; a bootstrap failure
leaves the caller's process/database untouched for private diagnosis and caller-owned cleanup.
