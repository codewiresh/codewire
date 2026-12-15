# The two Linux cw release compilations (#3119, #7840). build-cw-linux.sh
# submits one export target per job through cw-release-linux.hcl and verifies
# what comes back.
#
# The main context is a credential-free clone of exactly the selected source
# commit, .git included: package-cw-release.sh binds the source with git, so
# cw-release-linux.Dockerfile.dockerignore admits everything and overrides the
# source's own .dockerignore. The named context workflow-scripts is the
# workflow ref's scripts/ tree, whose packaging script runs unchanged, as the
# in-job build runs it today. local-runtime is the packed local VM runtime, or
# an empty directory when the run packed none.
#
# x86_64-unknown-linux-musl builds on the linux/amd64 trusted BuildKit builder
# from codewire-rust-base. aarch64-unknown-linux-gnu builds natively on the
# linux/arm64 BuildKit node (ci-arm64-builder, #7840) so the two compiles run
# in parallel without contending on the 16 GiB x86_64 builder. Neither stage
# runs under emulation.

FROM codewire-rust-base AS cw-release-tools
ARG ZIG_VERSION
ARG ZIG_X86_64_LINUX_SHA256
ARG CARGO_ZIGBUILD_VERSION
ARG TOOLS_CARGO_BUILD_JOBS
# rust-base carries Rust 1.100.0 and protoc 35.1 at their pins. The release
# targets and the components rust-toolchain.toml names are installed here, so
# no build ever reaches rustup's network.
RUN set -eu; \
    test -n "$ZIG_VERSION" && test -n "$ZIG_X86_64_LINUX_SHA256" && test -n "$CARGO_ZIGBUILD_VERSION"; \
    rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-gnu; \
    rustup component add clippy rustfmt; \
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
      --retry 5 --retry-all-errors --connect-timeout 20 \
      --output /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz"; \
    echo "${ZIG_X86_64_LINUX_SHA256}  /tmp/zig.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/zig.tar.xz -C /opt; \
    mv "/opt/zig-x86_64-linux-${ZIG_VERSION}" /opt/zig; \
    rm /tmp/zig.tar.xz; \
    cargo install --locked --root /opt/cargo-zigbuild ${TOOLS_CARGO_BUILD_JOBS:+--jobs "$TOOLS_CARGO_BUILD_JOBS"} \
      cargo-zigbuild --version "$CARGO_ZIGBUILD_VERSION"; \
    rm -rf /usr/local/cargo/registry; \
    test "$(/opt/zig/zig version)" = "$ZIG_VERSION"; \
    test "$(/opt/cargo-zigbuild/bin/cargo-zigbuild --version)" = "cargo-zigbuild $CARGO_ZIGBUILD_VERSION"; \
    test "$(rustup target list --installed | LC_ALL=C sort | tr '\n' ' ')" = \
      'aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu x86_64-unknown-linux-musl '
ENV PATH="/opt/zig:/opt/cargo-zigbuild/bin:${PATH}"

FROM cw-release-tools AS cw-release-source
COPY . /src

FROM cw-release-source AS cw-release-build-x86_64-unknown-linux-musl
ARG CW_RELEASE_VERSION
ARG CW_RELEASE_SOURCE_SHA
ARG CW_RELEASE_TAG_OBJECT_SHA
ARG CW_RELEASE_HAS_RUNTIME
ARG CW_RELEASE_TARGET_CACHE
ARG CARGO_BUILD_JOBS
ARG CARGO_HTTP_TIMEOUT=20
ARG CARGO_NET_RETRY=5
ENV CW_RELEASE_TARGET=x86_64-unknown-linux-musl
RUN --mount=type=bind,from=workflow-scripts,target=/workflow/scripts \
    --mount=type=bind,from=local-runtime,target=/local-runtime \
    --mount=type=cache,id=cw-release-cargo-registry-x86_64-unknown-linux-musl,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cw-release-cargo-git-x86_64-unknown-linux-musl,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=cw-release-target-x86_64-unknown-linux-musl,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=cw-release-sccache-x86_64-unknown-linux-musl,target=/var/cache/sccache,sharing=locked \
    --mount=type=cache,id=cw-release-zig-x86_64-unknown-linux-musl,target=/var/cache/zig,sharing=locked \
    /workflow/scripts/ci/release/cw-release-linux-build.sh

# Native linux/arm64 toolchain on ci-arm64-builder (#7840): same pinned Rust
# image digest, protoc 35.1, zig and cargo-zigbuild as the amd64 stage so
# package-cw-release.sh links aarch64-unknown-linux-gnu identically.
FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS cw-release-tools-arm64
ARG ZIG_VERSION
ARG ZIG_AARCH64_LINUX_SHA256
ARG CARGO_ZIGBUILD_VERSION
ARG TOOLS_CARGO_BUILD_JOBS
ADD --checksum=sha256:01bf9d08808c7f96678b63f4bd8efa559bb4f83d5a7a270d5edaf507f9d5d9cf \
  https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-aarch_64.zip \
  /tmp/protoc.zip
ADD --checksum=sha256:821a86343191aa1cbab74bd42f9e93c9a63bf85e4742945f40d3ae84193c1c77 \
  https://github.com/mozilla/sccache/releases/download/v0.17.0/sccache-v0.17.0-aarch64-unknown-linux-musl.tar.gz \
  /tmp/sccache.tar.gz
RUN set -eu; \
    test -n "$ZIG_VERSION" && test -n "$ZIG_AARCH64_LINUX_SHA256" && test -n "$CARGO_ZIGBUILD_VERSION"; \
    test "$(rustc --version)" = 'rustc 1.100.0 (0ef1bc386 2026-11-09)'; \
    unzip -q /tmp/protoc.zip -d /opt/protoc; \
    rm /tmp/protoc.zip; \
    test "$(/opt/protoc/bin/protoc --version)" = 'libprotoc 35.1'; \
    tar -xzf /tmp/sccache.tar.gz -C /tmp; \
    install -m 0755 /tmp/sccache-v0.17.0-aarch64-unknown-linux-musl/sccache /usr/local/bin/sccache; \
    rm -rf /tmp/sccache.tar.gz /tmp/sccache-v0.17.0-aarch64-unknown-linux-musl; \
    test "$(/usr/local/bin/sccache --version)" = 'sccache 0.17.0'; \
    rustup component add clippy rustfmt; \
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
      --retry 5 --retry-all-errors --connect-timeout 20 \
      --output /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VERSION}/zig-aarch64-linux-${ZIG_VERSION}.tar.xz"; \
    echo "${ZIG_AARCH64_LINUX_SHA256}  /tmp/zig.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/zig.tar.xz -C /opt; \
    mv "/opt/zig-aarch64-linux-${ZIG_VERSION}" /opt/zig; \
    rm /tmp/zig.tar.xz; \
    cargo install --locked --root /opt/cargo-zigbuild ${TOOLS_CARGO_BUILD_JOBS:+--jobs "$TOOLS_CARGO_BUILD_JOBS"} \
      cargo-zigbuild --version "$CARGO_ZIGBUILD_VERSION"; \
    rm -rf /usr/local/cargo/registry; \
    test "$(/opt/zig/zig version)" = "$ZIG_VERSION"; \
    test "$(/opt/cargo-zigbuild/bin/cargo-zigbuild --version)" = "cargo-zigbuild $CARGO_ZIGBUILD_VERSION"; \
    test "$(rustup target list --installed | LC_ALL=C sort | tr '\n' ' ')" = \
      'aarch64-unknown-linux-gnu '
ENV PATH="/opt/protoc/bin:/opt/zig:/opt/cargo-zigbuild/bin:${PATH}"

FROM cw-release-tools-arm64 AS cw-release-source-arm64
COPY . /src

FROM cw-release-source-arm64 AS cw-release-build-aarch64-unknown-linux-gnu
ARG CW_RELEASE_VERSION
ARG CW_RELEASE_SOURCE_SHA
ARG CW_RELEASE_TAG_OBJECT_SHA
ARG CW_RELEASE_HAS_RUNTIME
ARG CW_RELEASE_TARGET_CACHE
ARG CARGO_BUILD_JOBS
ARG CARGO_HTTP_TIMEOUT=20
ARG CARGO_NET_RETRY=5
ENV CW_RELEASE_TARGET=aarch64-unknown-linux-gnu
RUN --mount=type=bind,from=workflow-scripts,target=/workflow/scripts \
    --mount=type=bind,from=local-runtime,target=/local-runtime \
    --mount=type=cache,id=cw-release-cargo-registry-aarch64-unknown-linux-gnu,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cw-release-cargo-git-aarch64-unknown-linux-gnu,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=cw-release-target-aarch64-unknown-linux-gnu,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=cw-release-sccache-aarch64-unknown-linux-gnu,target=/var/cache/sccache,sharing=locked \
    --mount=type=cache,id=cw-release-zig-aarch64-unknown-linux-gnu,target=/var/cache/zig,sharing=locked \
    /workflow/scripts/ci/release/cw-release-linux-build.sh

# Each target has its own locked Cargo registry, git and target caches, and the
# two stages run on separate native BuildKit builders (x86_64 trusted builder
# and ci-arm64-builder, #7840).

# The export targets: the executable, its SHA-256 line and the admission line
# package-cw-release.sh printed for it, nothing else.
FROM scratch AS cw-x86_64-unknown-linux-musl
COPY --from=cw-release-build-x86_64-unknown-linux-musl /out/ /

FROM scratch AS cw-aarch64-unknown-linux-gnu
COPY --from=cw-release-build-aarch64-unknown-linux-gnu /out/ /
