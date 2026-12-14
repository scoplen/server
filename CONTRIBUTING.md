# Contributing

Read the [project principles](PROJECT_PRINCIPLES.md) and run the checks in
[AGENTS.md](AGENTS.md). Include tests for failure paths when behavior changes.
Coordinate wire format changes through [Scoplen Proto](https://github.com/scoplen/proto).
Keep the Rust dependencies and generated browser types on the same pinned revision.

For the bundled Console, `pnpm --dir web/console prepare:browser` requires the pinned
Rust toolchain with `wasm32-unknown-unknown`, wasm-bindgen-cli 0.2.129 and a native C
toolchain. On Linux install Clang and LLVM as well. Build the assets using
`pnpm --dir web/console build` after preparation.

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
