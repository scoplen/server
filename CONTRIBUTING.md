# Contributing

Read the [project principles](PROJECT_PRINCIPLES.md) and run the checks in
[AGENTS.md](AGENTS.md). Include tests for failure paths when behavior changes.
Coordinate wire format changes through [Scoplen Proto](https://github.com/scoplen/proto).
Keep the Rust dependencies and generated browser types on the same pinned revision.

## Dependency checks

Run `cargo install --locked cargo-audit@0.22.2` once, then run
`node --test scripts/check-advisories.test.mjs`, `node scripts/check-advisories.mjs`
and `pnpm audit --audit-level high` from the root. CI runs these checks daily
and on every change. Review lower-severity notices with `pnpm audit`.

Raw `cargo audit` still reports [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html).
The check reports both findings and verifies their dependency paths. The
optional SQLx MySQL dependency on RSA 0.9.10 must stay outside the resolved
build. RSA 0.10.0-rc.19 is limited to the pinned SSH key library. The
Server verifies public SSH keys and signs user certificates with Ed25519.
Reassess before adding any private RSA operations. Move to the patched
RSA release with the next compatible SSH library upgrade.

## Build and sign-off

The default Docker target builds the pinned independent Console. Update the
archive URL, SHA-256, browser revision check and image labels together.
Run the [bundle export](docs/personal-container.md#offline-console-delivery-and-rollback)
and `node --test scripts/check-personal-container.test.mjs`. The Server's
generated API types also typecheck the independent frontend during the build.

For the fallback Console, `pnpm --dir web/console prepare:browser` requires the pinned
Rust toolchain with `wasm32-unknown-unknown`, wasm-bindgen-cli 0.2.129 and a native C
toolchain. On Linux install Clang and LLVM as well. Build the assets using
`pnpm --dir web/console build` after preparation.

On Windows with PowerShell 7.4 or later, run the isolated HTTPS restart
check after building both bundles. Use the actual Cargo target directory
in place of `target` if it differs. The check validates every asset and
the five entry paths through a switch to the fallback and back.

```powershell
cargo build --locked -p scoplen-server --bin spl-server --example personal_live_bootstrap
./scripts/test-native-personal-restart.ps1 -ServerBinary target/debug/spl-server.exe -FixtureBinary target/debug/examples/personal_live_bootstrap.exe -ConsoleDirectory ./console-bundle -RollbackConsoleDirectory ./web/console/dist
```

Use `type(scope): description` for commit subjects, with a lowercase type and scope.
Sign off each commit with `git commit -s` to certify your contribution under the
[Developer Certificate of Origin](https://developercertificate.org/).

```text
Signed-off-by: Your Name <you@example.com>
```

Do not commit generated secrets, local data, `.env` files, or deployment credentials.

The DCO workflow treats the signed repository-import snapshot in
`DCO_IMPORT_BASELINE` as the boundary of the imported history. An initial default-branch push
checks that snapshot and every descendant commit. A new branch checks all commits absent from
the fetched default branch, including side branches merged into it. Published default-branch
history is not rechecked. Later pushes and pull requests check their full event range. Missing
default-branch refs fail the check. A signed tip cannot hide an unsigned intermediate commit.
If a checkout lacks the previous push revision, the check fetches its exact SHA from origin
before comparing the two revisions.
Run `bash scripts/test-dco.sh` to verify these cases locally.

If a published commit accidentally lacks its sign-off, its original author can add a later
signed commit that explicitly certifies the original contribution under the DCO. Include a
`DCO-Remediation-For: <full-40-character-commit-hash>` trailer for each certified ancestor.
The certification commit must be authored by that same name and email and contain their exact
`Signed-off-by` identity. Only certifications reachable from the checked head count. This
preserves published history. Only the original author may certify the contribution.
Use `git merge --signoff` for every merge.
