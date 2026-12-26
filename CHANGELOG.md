# Changelog

## Unreleased

- Sync encrypted SSH hosts and credentials between enrolled devices on a self-hosted server.
- Invite team members and manage access policies from the Account console.
- Advertise deployment-wide Organization and Team availability through the authenticated capabilities endpoint.
- Remove expired Device and Operator sign-in challenges in the background, including on idle deployments. [Authentication data and expiry](docs/architecture.md#authentication-data-and-expiry)
- Disable standalone Console routes on managed deployments while retaining scoped Team panels for registered hosts. [Console settings](docs/architecture.md#console-assets)
- Connect a team to EvenRel to require a recent sign-in or an online permission check for SSH certificates.
- Deploy a single node with SQLite or PostgreSQL. For SQLite with local storage, use `splctl` to create and verify encrypted backups and restore to a new directory.
