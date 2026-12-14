# Repository guidance

Read [Contributing](CONTRIBUTING.md) and the [project principles](PROJECT_PRINCIPLES.md).
Keep shared wire types in [Scoplen Proto](https://github.com/scoplen/proto).
Consume the exact revision pinned in [Cargo.toml](Cargo.toml). Keep client and server
source independent. Do not read or depend on the desktop client's source.

## Commands

Use the pinned Rust and Node toolchains for local checks.

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console prepare:browser
pnpm --dir web/console lint
pnpm --dir web/console typecheck
pnpm --dir web/console test
```

Every commit must include a `Signed-off-by:` trailer. Do not publish images, packages, or
references from an agent checkout.
