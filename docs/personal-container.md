# Personal container deployment

This single-node deployment runs all server roles, SQLite, local object storage
and the native Console in one container. It uses a read-only root filesystem,
runs as UID/GID `65532:65532` and writes to a private data volume.

For a new single-node PostgreSQL deployment, use the
[PostgreSQL Compose override](postgres-container.md) with this same server image and TLS setup.

Use this profile for evaluation. Restrict access to the published port before
startup. This configuration accepts new account registrations and binds to all
interfaces by default. Selecting all roles does not provide a complete managed
SSH gateway.

Use the bundled `splctl` to [create, verify and restore encrypted archives](operations.md).
The worker can [schedule daily local archives](operations.md#schedule-daily-local-archives)
when explicitly enabled.

## Prerequisites

- Docker with Linux containers, BuildKit and Docker Compose v2 or later.
- A DNS name resolving to this host, and a browser-trusted certificate for that exact name.
- An existing private certificate directory outside this checkout containing `fullchain.pem`
  and `private-key.pem`. The directory and both files must be readable by container UID 65532.
  On Linux, a dedicated directory owned by `65532:65532` with mode `0500` and files with mode
  `0400` meets this requirement. Provision a restricted copy. Keep the original key permissions intact.
  Do not use a world-readable key.

The server's generated internal CA does not provide browser trust for its public HTTPS listener.
The DNS name and externally reachable port must match the configured origin. This example
terminates TLS directly on container port 8443. No reverse proxy is required.

## Configure and start

Run from the server repository root. Copy `deploy/.env.example` to `deploy/.env`, then set the following variables.

| Variable | Value |
| --- | --- |
| `SCOPLEN_SERVER_HOST` | Certificate DNS name, without a scheme, port, or path. Required. |
| `SCOPLEN_TLS_DIRECTORY` | Absolute path of the existing private certificate directory. Required. |
| `SCOPLEN_HTTPS_PORT` | Public HTTPS port mapped to container port 8443. Defaults to `8443`. |
| `SCOPLEN_BIND_ADDRESS` | Host interface for the published port. Defaults to `0.0.0.0`. |
| `SPL_CONSOLE_ENABLED` | Set `false` to remove all browser pages from a Personal deployment. Defaults to `true`. [Hosted Team panels](architecture.md#console-assets) |
| `SPL_ORGANIZATIONS_ENABLED` | The Personal example sets `false`. Omitting it keeps existing deployments enabled. |
| `SPL_ORGANIZATIONS_ALLOW_CREATION` | Set to `true` to let authenticated Accounts create teams. Defaults to `false`. |

The default Compose project name is `scoplen-personal`. For another independent deployment,
supply the same explicit `--project-name` in every command so its data volume stays separate.
Missing required variables stop Compose before creating a service. A missing certificate
directory prevents startup. Keep the environment file and all keys out of Git.

```sh
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml config --quiet
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml build --build-arg SCOPLEN_BUILD_REVISION="$(git rev-parse HEAD)"
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml up --detach --no-build
```

The build records the full source revision. A build without a known revision
cannot create or validate encrypted archives. Preserve the matching image for recovery.

The image includes `spl-server`, `splctl`, the Console, font licenses and
[`deploy/personal.toml`](../deploy/personal.toml). A new Docker-managed data volume inherits the
image directory's UID/GID 65532 and mode `0700`. It retains the database, deployment encryption
key, audit signer, internal CA, and local objects. An existing volume keeps its existing
ownership and contents. Do not replace a deployment's keys or database to work around an error.

## Offline Console delivery and rollback

The default image includes [Console eca4e01](https://github.com/scoplen/console/tree/eca4e0125e3822a4b9c411a8c7ad8a5a3677401b).
The build checks the source archive digest and typechecks against the Server API.
No separate frontend process or connection to a public CDN is needed at runtime.

For an offline Docker installation, build the image on a connected machine.
Transfer the output of `docker image save --output scoplen-server.tar scoplen-server:local`
and verify its SHA-256 against a trusted copy before `docker image load --input scoplen-server.tar`.
Follow the normal TLS and data-volume setup, then use `up --detach --no-build`.
Keep the previous image under its own tag.

To deliver only the static Console to an existing compatible Server, run
`docker buildx build --target console-bundle --output type=local,dest=./console-bundle .`
into a fresh directory. Transfer the entire directory with its manifest and
licenses. Verify its digest independently before installation. Use a versioned
directory and set `SPL_CONSOLE_ASSETS_DIR` to its absolute path, or mount it
read-only at `/app/console` in the container. Restart the API role and check
the pages below. To roll back, restore the previous asset path or mount and
restart the API role. No database restore is needed for an asset change.

The `runtime-legacy` Docker target also builds the same Server with its
previous frontend. That fallback lacks the hosted Team approval screen.
Restore the independent bundle before submitting a new binding request.

## Check connectivity

Check the HTTPS listener from a host with DNS and certificate trust configured.

```text
curl --fail --show-error https://sync.example.com:8443/healthz
curl --fail --show-error https://sync.example.com:8443/readyz
```

Use the configured host/port. For a private certificate authority, supply its trusted PEM with
`--cacert`. Certificate hostname verification must remain enabled. Readiness checks the actual
database and object store. The distroless image has no shell or curl. Configuration validation
is not a replacement for these readiness requests. With the default settings, the native Console's Account entry
at `/`, Operator entries at `/setup` and `/operator`, invitations at `/join-team`
and the hosted approval screen at `/bind-team` must also load. Without a valid
request link, the approval screen must reject the request. Missing or invalid
console assets return 503 independently of `/readyz`. With the standalone Console
disabled, verify that each of these top-level pages returns 404 instead.

Run the read-only diagnostic command from inside the container.

```text
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml exec -T server /app/splctl doctor
```

This runs inside the container and uses its effective configuration to check the configured
public HTTPS host and port. That address must be reachable from the container. The check does
not substitute the internal listener port. For a private CA, provision its trusted public PEM
as `ca.pem` in the existing TLS directory and add
`--ca-certificate /run/scoplen/tls/ca.pem` to the command. System trust remains enabled.
The findings report configuration, health and readiness, with exit 0 for success and exit 1
for failure. Other diagnostics are explicitly `NOT CHECKED`. This command does not start or
repair a deployment, open storage or generate keys.

To check from another machine, including while the container is stopped, use a native
`splctl doctor --config <operator-config.toml>` with the same public host and port, and
`--ca-certificate <trusted-ca.pem>` when needed. Normal `SPL_` overrides apply. `splctl` does
not load Compose's `deploy/.env`. From a source checkout, run
`cargo run -p scoplen-ctl --bin splctl -- doctor --config spl-server.toml`.
Reachability is established only from the machine running the command.

## First Operator session

This procedure requires the standalone Console. On a managed deployment,
use the hosting service's management controls.

Read the initial setup link from the server logs in a private terminal.

```text
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml logs server
```

The first API initializer prints the complete one-hour setup link exactly once. This bootstrap
output contains a one-time credential. Keep Docker access and captured logs private, and do
not attach them to an issue or paste them into a shared terminal.

1. Open the complete HTTPS setup link in a current browser supporting Passkeys, WebCrypto,
   and Web Locks. Use its exact DNS name and port.
2. Choose **Create passkey** and complete your authenticator's verification and save action.
3. Choose **Sign in with passkey** and verify again. Setup itself creates no browser session.
4. Use **Sign out** when finished. Confirmed server sign out revokes this browser session.
   **Lock this tab** only discards local credentials.

Use `/operator` for later Operator sessions. The native Account browser entry is `/`.
Account registration and new Device admission use the native client. Existing Device
credentials continue to authenticate and sync.

Cancellation can start a fresh ceremony. An uncertain registration result requires attempting
fresh login with the saved Passkey. Do not automatically register again. An uncertain sign-out
response retains credentials for an explicit retry before expiry. Local locking leaves server
sign out unconfirmed.
Reloading the console requires a fresh Passkey login.

If a pending link expires or gets lost, issue a replacement on the server.

```text
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml exec server /app/splctl bootstrap --reissue-pending
```

It uses the same local database/KMS, invalidates old setup ceremonies, and prints a replacement
only after confirmed commit. Completed setup cannot reopen. This operation never resets accounts.

## Stop, restart, and data

```text
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml stop
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml up --detach --no-build
```

The image uses SIGINT so the existing supervisor closes its owned tasks gracefully. Restarting
retains the original setup state, accounts, keys and objects. After replacing TLS
files, restart the container to load them. After changing source/assets, rebuild the image and
recreate the service. `down` removes the service while retaining its named volume. `down --volumes`
deletes the database and keys and must not be used for a deployment you intend to keep.
Shutdown fences notification connections and allows up to 10 seconds for requests, role tasks and
database pools to drain. If it times out, the server cancels remaining tasks and reports an error.
Its deployment lease remains held until the container process exits. Wait for the container to stop
before any offline copy. Do not delete `deployment.lease` from the data volume to bypass an
occupied lock.

## Allow team creation

Set both `SPL_ORGANIZATIONS_ENABLED=true` and `SPL_ORGANIZATIONS_ALLOW_CREATION=true` in
`deploy/.env` and run the same `up --detach --no-build` command to recreate the service with
the new environment. Changing this policy does not require an image rebuild or a new data
volume. Only the exact lowercase values `true` and `false` are valid. Another value stops
server configuration validation before startup. Setting only `SPL_ORGANIZATIONS_ALLOW_CREATION` back to `false` blocks new creation
while preserving current membership discovery and exact creation confirmation. Team creation
adds the Account as its initial owner without moving its Personal data or granting Operator
access. The native team APIs include named-recipient invitations, membership administration,
dissolution, typed inventory and persisted policies on either database.
See [teams and enterprise identity](teams.md) for permissions and optional EvenRel setup.

## Upgrade and recover SQLite

Before upgrading an existing SQLite schema, the server creates and verifies a standalone
`pre-migration-<UUIDv7>.sqlite` snapshot in `/var/lib/spl/scoplen.sqlite.migration-snapshots/`.
Committed WAL pages are included. The three newest completed snapshots are retained. Fresh empty
databases and restarts without pending migrations do not create snapshots. Snapshot or retention
failure prevents migrations. The private `scoplen.sqlite.migration.lock` file remains in the data
volume and serializes startup. Do not remove it while a server or recovery process may be active.
A second startup waits up to five seconds, then stops if the lock is still held. Let the active
startup finish before retrying.

A failed migration stops startup and retains its pre-upgrade snapshot. Each migration is atomic,
but earlier migrations in the same upgrade may already have committed. Recovery is an explicit
offline operation with the matching old image and original keys/objects. Never mix a recovered
database with the newer database's WAL/SHM files. Interrupted `.partial` files and unrecognized
entries are not retention candidates and remain for inspection. Snapshot files contain private
database material and are not an encrypted, complete deployment archive.

Use the [offline archive procedure](operations.md) before an upgrade. Stop every process
using the deployment, then run the matching image's `splctl backup create` and `backup verify`
commands. The archive includes the standalone WAL-complete database, required local keys and
objects. External TLS requirements are recorded and must be provisioned separately.
Restore with the exact archived revision into an absent child of a fresh private parent volume,
then apply the reported data/KMS/audit/object paths and retain the original public origin.
Do not restore over the mounted volume root or an existing deployment. Check the recovered
service and a subsequent persistent restart before retiring the original volume.
