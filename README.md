# Scoplen Server

Host your own Scoplen workspace. Sync encrypted SSH hosts and credentials across
your computers, invite teammates and decide who can connect to each host.

[Website](https://scoplen.com/) · [Desktop & CLI](https://github.com/scoplen/client) · [Console](https://github.com/scoplen/console) · [Server guide](docs/architecture.md)

> **Exploration · Active maintenance**
>
> Use an isolated deployment for evaluation. The default container listens on
> all interfaces and accepts new account registrations. Restrict network access
> before starting it.

## Start a single node

The [Personal deployment](docs/personal-container.md) runs the server, web
console and SQLite in one Linux container. It keeps the database, local objects
and deployment keys in a private Docker volume.

1. Install Docker with BuildKit and Compose v2. Point a DNS name at the host.
2. Put a browser-trusted certificate for that name in a private directory
   alongside its key. Container UID `65532` needs read access to `fullchain.pem`
   and `private-key.pem`.
3. Copy [`deploy/.env.example`](deploy/.env.example) to `deploy/.env`. Set
   `SCOPLEN_SERVER_HOST` to the DNS name and `SCOPLEN_TLS_DIRECTORY` to that
   directory's absolute path. To limit exposure, set `SCOPLEN_BIND_ADDRESS`
   to a private interface reachable by your devices.

Run these commands from the repository root. Keep the image for backup recovery.

```sh
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml config --quiet
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml build --build-arg SCOPLEN_BUILD_REVISION="$(git rev-parse HEAD)"
docker compose --env-file deploy/.env -f deploy/compose.personal.yaml up --detach --no-build
```

Check `https://sync.example.com:8443/readyz` with your own host and public port.
Then [open the private setup link](docs/personal-container.md#first-operator-session)
within one hour, create an Operator passkey and sign in at `/operator`.

## Connect your devices

In the Scoplen desktop app, use the same HTTPS address to create an account.
Sign in to that account on your second computer and complete device enrollment.
Add a host on the first computer and check that it appears on the second.

Use `/` for the Account console. To let account holders create teams, set
`SPL_ORGANIZATIONS_ALLOW_CREATION=true` and recreate the service. Team owners
can invite members without giving them access to deployment administration.

## Operate the server

| Task | Guide |
| --- | --- |
| Configure TLS, diagnose startup or serve a different Console build | [Server configuration](docs/architecture.md) |
| Use PostgreSQL for a new deployment | [PostgreSQL container](docs/postgres-container.md) |
| Manage access or connect EvenRel | [Teams and enterprise identity](docs/teams.md) |
| Encrypt a backup, schedule daily archives or restore SQLite | [Backup and restore](docs/operations.md) |
| Run the server on Windows | [Data directory permissions](docs/windows-data-directory.md) |

Protect setup links, keys and backups. A copy of the SQLite database alone
cannot restore a deployment. Report vulnerabilities [privately](SECURITY.md).

Scoplen is a Plystra project. The full Plystra philosophy applies through our
[project principles](PROJECT_PRINCIPLES.md).

[AGPL-3.0-only](LICENSE) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
