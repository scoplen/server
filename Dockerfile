# SPDX-License-Identifier: AGPL-3.0-only
FROM node:24.16.0-bookworm-slim@sha256:2c87ef9bd3c6a3bd4b472b4bec2ce9d16354b0c574f736c476489d09f560a203 AS console-dependencies
WORKDIR /src

FROM console-dependencies AS legacy-dependencies
COPY pnpm-lock.yaml pnpm-workspace.yaml ./
COPY web/console/package.json ./web/console/package.json
RUN npm install --global "$(node -p "require('./web/console/package.json').packageManager")"
RUN --mount=type=cache,id=scoplen-server-pnpm,target=/pnpm/store,sharing=locked \
    pnpm install --frozen-lockfile --store-dir=/pnpm/store \
       --fetch-timeout=120000 --fetch-retries=2
COPY scripts/sync-console-contract.mjs ./scripts/sync-console-contract.mjs

FROM rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6 AS browser-tools
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
       build-essential ca-certificates clang git llvm pkg-config \
    && rm -rf /var/lib/apt/lists/*
ENV CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/browser-target
COPY --from=console-dependencies /usr/local/bin/node /usr/local/bin/node
ARG TARGETARCH
RUN --mount=type=cache,id=scoplen-browser-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=scoplen-browser-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=scoplen-browser-target-linux-${TARGETARCH},target=/browser-target,sharing=locked \
    rustup target add wasm32-unknown-unknown \
    && cargo install --locked wasm-bindgen-cli --version 0.2.129
WORKDIR /src

FROM browser-tools AS legacy-browser
COPY scripts/sync-console-contract.mjs ./scripts/sync-console-contract.mjs
COPY web/console/scripts/prepare-browser.mjs ./web/console/scripts/prepare-browser.mjs
RUN --mount=type=cache,id=scoplen-browser-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=scoplen-browser-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=scoplen-browser-target-linux-${TARGETARCH},target=/browser-target,sharing=locked \
    node web/console/scripts/prepare-browser.mjs

FROM legacy-dependencies AS legacy-console
COPY web/console/ ./web/console/
COPY --from=legacy-browser /src/web/console/.browser/ ./web/console/.browser/
RUN pnpm --dir web/console build

FROM console-dependencies AS console-source
ADD --checksum=sha256:ff307a67b84daa5e836b5aede957a0a24740532b4542c710509f490fe30e3fd9 \
    https://codeload.github.com/scoplen/console/tar.gz/50196cf75205bdc5a02271a70f0621a7b764c7f8 /tmp/console.tar.gz
RUN tar -xzf /tmp/console.tar.gz --strip-components=1 \
    && grep -Fq '9a18602c84867a521a0d6b31d1910a68fd5c046b' scripts/sync-console-contract.mjs

FROM browser-tools AS browser-build
COPY --from=console-source /src/scripts/ ./scripts/
RUN --mount=type=cache,id=scoplen-browser-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=scoplen-browser-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=scoplen-browser-target-linux-${TARGETARCH},target=/browser-target,sharing=locked \
    node scripts/prepare-browser.mjs

FROM scratch AS browser-package
COPY --from=browser-build /src/.browser/ /

FROM oven/bun:1.3.14@sha256:e10577f0db68676a7024391c6e5cb4b879ebd17188ab750cf10024a6d700e5c4 AS console-bun
FROM console-source AS console-build
COPY --from=console-bun /usr/local/bin/bun /usr/local/bin/bun
RUN bun install --frozen-lockfile
COPY --from=browser-package / ./.browser/
# Typecheck against the Server's generated public API without altering the shipped source.
RUN --mount=type=bind,source=web/console/src/generated/api.ts,target=/src/app/lib/protocol/generated/api.ts \
    bun run typecheck
RUN bun run build

FROM scratch AS console-bundle
COPY --from=console-build /src/dist/ /

FROM rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6 AS server-build
ARG SCOPLEN_BUILD_REVISION
ENV SCOPLEN_BUILD_REVISION=${SCOPLEN_BUILD_REVISION}
RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
       build-essential ca-certificates cmake git perl pkg-config \
    && rm -rf /var/lib/apt/lists/*
ENV CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY vendor/sqlx-sqlite-0.8.6/ ./vendor/sqlx-sqlite-0.8.6/
ARG TARGETARCH
RUN --mount=type=cache,id=scoplen-server-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=scoplen-server-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=scoplen-server-target-linux-${TARGETARCH},target=/src/target,sharing=locked \
    touch Cargo.toml Cargo.lock rust-toolchain.toml \
    && find crates vendor -type f -exec touch {} + \
    && cargo build --locked --release \
       -p scoplen-server --bin spl-server -p scoplen-ctl --bin splctl \
    && install -d -m 0700 -o 65532 -g 65532 /container-data/spl \
    && install -D -m 0755 target/release/spl-server /out/spl-server \
    && install -D -m 0755 target/release/splctl /out/splctl

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS runtime-base
LABEL org.opencontainers.image.title="Scoplen server" \
      org.opencontainers.image.source="https://github.com/scoplen/server" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=server-build /out/spl-server /out/splctl /app/
COPY --from=server-build --chown=65532:65532 --chmod=0700 /container-data/ /var/lib/
COPY deploy/personal.toml /etc/scoplen/personal.toml
COPY LICENSE /app/LICENSE
COPY --from=server-build /src/vendor/sqlx-sqlite-0.8.6/LICENSE-APACHE /src/vendor/sqlx-sqlite-0.8.6/LICENSE-MIT /app/licenses/sqlx-sqlite/
ENV SPL_CONFIG=/etc/scoplen/personal.toml
WORKDIR /app
USER 65532:65532
EXPOSE 8443
STOPSIGNAL SIGINT
ENTRYPOINT ["/app/spl-server"]

FROM runtime-base AS runtime-legacy
COPY --from=legacy-console /src/web/console/dist/ /app/console/

FROM runtime-base AS runtime
LABEL io.scoplen.console.revision="50196cf75205bdc5a02271a70f0621a7b764c7f8" \
    io.scoplen.console.proto="9a18602c84867a521a0d6b31d1910a68fd5c046b"
COPY --from=console-bundle / /app/console/
