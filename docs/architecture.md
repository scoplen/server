# How Scoplen Server works

`spl-server` runs one or more roles in a single process. The
[Personal container](personal-container.md) runs all roles and serves the
Console and APIs from a single HTTPS origin.

| Role | Responsibility |
| --- | --- |
| `api` | Serves the Console, account and administration APIs, sync requests and notifications. |
| `worker` | Runs background tasks including retention, job recovery and optional daily SQLite archives. |
| `edge` | Provides the public listener without Console routes when run alone. |
| `ca` and `gateway` | Standalone processes skip database setup. Selecting these roles alone does not provide managed SSH access. |

The `api`, `worker` and `edge` roles open the configured SQLite or PostgreSQL
database and apply forward migrations. Back up the complete deployment before
upgrading. Keep its keys, database, files and public origin together.

## Configuration and HTTPS

Pass a TOML file to `spl-server --config`. Nonempty `SPL_` environment variables
override its values. See [example overrides](../.env.example) and the
[container configuration](../deploy/personal.toml).

| `tls.mode` | Setup |
| --- | --- |
| `files` | Serve HTTPS directly with `tls.cert_file` and `tls.key_file`. Restart after replacing the files. |
| `acme` | Set `tls.acme_email` and route external port 443 to this listener for Let's Encrypt TLS-ALPN-01. Protect the account and certificate cache in `server.data_dir/acme-cache`. |
| `plain` | Restrict the listener to a trusted network behind a TLS terminator. |

Choose a stable DNS name for `server.public_host` before first setup. Set
`server.public_port` to the external HTTPS port, even when the local
`server.listen_port` differs. The server uses that configured origin for setup
links and ignores forwarding headers when generating them. Once setup starts,
the server refuses a different origin on restart. Restore the original host
and port if startup fails after a configuration change.

### Check a deployment

```sh
spl-server --config spl-server.toml --validate-config
splctl doctor --config spl-server.toml
```

`doctor` checks the configuration, `/healthz` and `/readyz` from the machine
running it. For a private CA, add `--ca-certificate deployment-ca.pem`.
Exit codes are 0 for success, 1 for a failed check and 2 for invalid arguments.
The command leaves storage and keys untouched. Check the Console and backups
separately, even when readiness succeeds.

## Accounts, devices and operators

The first API initializer prints a one-time setup link valid for one hour.
Keep its output private. Use [Operator setup](personal-container.md#first-operator-session)
to register a passkey at `/setup`. Sign in at `/operator` to administer the
deployment. A completed setup cannot be reopened by reissuing the link.

People register Accounts and admit new devices in the native client. They
can then use the Account Console at `/`. Set `accounts.registration_enabled`
to `false` to close new registrations while retaining existing sign-in.
Team creation is a separate control. See [teams and enterprise identity](teams.md)
for team permissions and optional EvenRel integration.

### Authentication data and expiry

The server checks expiry during authentication. Run the `worker` role even on
quiet deployments to remove expired rows when nobody is signing in.

| Stored data | Purpose | Validity or retention |
| --- | --- | --- |
| Account request challenges and password attempts | Bind one sign-in or account action to its original request | Up to 2 minutes |
| Device identifier and challenge digest | Verify a fresh proof from that device | 2 minutes |
| Operator passkey setup or login state, including browser binding | Verify the registration or login response | Up to 5 minutes. The initial setup link has its own one-hour limit. |
| Account browser access token digest | Validate browser requests | 10 minutes |
| Device, Operator and Account browser refresh families and token digests | Rotate sessions and detect replay, even for spent tokens | 30 days from initial sign-in. Rotation does not extend the deadline. |
| Digest of each used Account ID | Prevent reuse of a former identity | Lifetime of this deployment, including after Account removal. The digest is pseudonymous. |

The Worker checks at startup and every 30 seconds. Each pass removes up to
128 expired device challenges and 128 expired Operator ceremonies. Watch
`removed_device_challenges`, `removed_operator_ceremonies` and cleanup
errors. Repeated full batches can indicate a backlog. Database locks,
downtime or a backlog can delay removal without extending validity.

These passes leave enrolled credentials, security audits and revocations
intact. They cannot remove copies in [backup archives](operations.md).
Before collecting data, disclose who operates your installation, the
grounds for each use, your retention and backup schedules, who can read
records and how to reach you about access or deletion.

## Encrypted sync

Devices authenticate with their enrolled credentials and a proof bound to
each request. The server checks the token, device certificate, requested
scope and vault access. It verifies signatures and key epochs before storing
encrypted objects. Clients pull changes, read snapshots and acknowledge the
last sequence they have processed.

`/sync/v1/notify` sends change notifications over WebSocket. A notification
contains no object data or key material. Clients should pull changes after
reconnecting and poll while notifications are unavailable. If the reply to
a write is lost, check its result before resubmitting it.

SQLite delivers notifications in the API process. PostgreSQL delivers them
to API replicas through LISTEN. A failed subscription closes connections so
clients can reconnect and pull missed changes.

## Console assets

The default container serves the independent [Console](https://github.com/scoplen/console)
from `/app/console`. Its image labels identify the Console and browser protocol
revisions. See [offline delivery and rollback](personal-container.md#offline-console-delivery-and-rollback).
Outside the container, set `SPL_CONSOLE_ASSETS_DIR` to the absolute path of
the extracted Console bundle. The unconfigured relative path remains
`web/console/dist` for existing installations. Restart
the API role after replacing the build. It checks the asset manifest at
startup. Missing or invalid assets return HTTP 503 on Console routes while
API and readiness checks can still succeed.

Use the configured HTTPS origin in a browser with WebCrypto, Web Locks,
Workers and WebAssembly. Operators also need passkey support.

Standalone browser access is on by default. Set `console.enabled = false`
or `SPL_CONSOLE_ENABLED=false` on every API replica and restart to remove
`/`, `/setup`, `/operator` and `/join-team`. Check for HTTP 404 on these
paths. The API, health and readiness endpoints keep their existing rules.
Personal deployments with this setting serve no Console files.

An isolated Team deployment with Organizations enabled and an active
registered hosting service retains just two embedded pages and their
manifest-validated assets. The host can load `/manage-team` for team
administration and `/bind-team` for Owner approval. Use a Console build
that supports both hosted panels. A missing or older bundle returns HTTP 503
to eligible frames. Keep the previous compatible bundle available for rollback.

Serve the parent page at its registered HTTPS origin, distinct from the
deployment origin. Set `referrerpolicy="origin"` on the iframe and preserve
`Referer`, `Sec-Fetch-Dest` and `Sec-Fetch-Mode` at the reverse proxy. Only
iframe navigations from that origin without a query string can load the
pages. Top-level visits return HTTP 404. The response restricts all frame
ancestors to that one origin. These browser controls grant no API permissions.
Scoplen still authenticates each user and checks current authority.

## Hosted Personal registration

On a deployment reserved for grant-required Personal registrations, enable
`accounts.registration_enabled` and configure `[[hosted_personal.services]]` in
the server TOML. Use the exact canonical HTTPS hosting origin, a positive
`generation`, and `enabled = true`. Set `credential_digest` to the unpadded
base64url SHA-256 digest of the raw 32 bytes in the service's dedicated `spr_`
credential. Keep that credential in the registered service's secret store.
Use the same registry and native public HTTPS origin on every API replica.

Keep each registered origin in the configuration. To rotate its credential,
increment the generation and supply the new digest. To disable it, increment
the generation, set `enabled = false`, and omit the digest. Startup rejects
stale generations, incomplete registries and changes to the retained native
origin. A rotation invalidates unconsumed grants. The current credential can
still confirm a committed receipt for that service. Run the Worker role so
expired unused grants are retired in bounded batches.

The native client presents the grant secret to the hosted registration challenge
endpoint. The hosting service calls the issue, read and cancel endpoints
under its dedicated credential. Scoplen links the grant to a native registration
challenge and stores the service receipt with the original registration
transaction. Existing Accounts use their native password and Device admission
on every new device.

## Hosted Team binding

For an isolated Team runtime, configure `[hosted_team]` with its opaque `allocation_id`
and one `[[hosted_team.services]]` entry per registered hosting origin. Keep each entry's
`generation` and `enabled` state consistent across API replicas. Enable a service with
the unpadded base64url SHA-256 digest of its 32 random credential bytes. The hosting
service sends the original bytes as an unpadded base64url `sph_` bearer credential.
Supply the credential through the hosting service's secret channel.

Keep a disabled registration in the configuration with a higher generation and no
`credential_digest`. Advance the generation when rotating, disabling or re-enabling
a service. Startup rejects an omitted or stale registered entry and an attempt to
reuse the same database for a different deployment origin or allocation. A fresh
deployment without the profile keeps ordinary native Account and Organization flows.

Select a build of the independent `scoplen/console` that implements `/bind-team` via
`SPL_CONSOLE_ASSETS_DIR`. Start the binding in the hosting service. With standalone
access disabled, open the embedded approval panel there. Sign in with a native
password Account, select the Organization you
own, review the hosting service, tenant and allocation, then confirm. Return to the
hosting service to complete the association. New browser sessions acquire
`hosting:bind` when a registered service is enabled. Confirmation and redemption
check current native Owner authority. The Attempt, approvals and receipt share the
original five-minute expiry.
