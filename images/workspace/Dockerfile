# Codewire developer workspace. The production workflow and local verifier must
# supply the exact base image built from the same source tree.
ARG BASE_IMAGE_REF

# The developer Rust toolchain shipped in the workspace, for the image's own
# platform. The workspace copies only its Cargo and Rustup homes.
FROM rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 AS cw-toolchain
RUN rustup component add --toolchain 1.100.0 rustfmt clippy

# Checksum-pinned compiler tools, selected for the build platform. Only protoc
# also enters the workspace, unpacked for the image's own platform.
FROM scratch AS sccache-amd64
ADD --checksum=sha256:67c4a96dd237c1f518f6b36083f270f9976d516f1e57fce891755ea782e50006 \
  https://github.com/mozilla/sccache/releases/download/v0.17.0/sccache-v0.17.0-x86_64-unknown-linux-musl.tar.gz /sccache.tar.gz
FROM scratch AS sccache-arm64
ADD --checksum=sha256:821a86343191aa1cbab74bd42f9e93c9a63bf85e4742945f40d3ae84193c1c77 \
  https://github.com/mozilla/sccache/releases/download/v0.17.0/sccache-v0.17.0-aarch64-unknown-linux-musl.tar.gz /sccache.tar.gz
FROM scratch AS protoc-amd64
ADD --checksum=sha256:6930ebf62bd4ea607b98fff052596c6ee564b9835b4ce172c75a3f53ae9d91b7 \
  https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-x86_64.zip /protoc.zip
FROM scratch AS protoc-arm64
ADD --checksum=sha256:01bf9d08808c7f96678b63f4bd8efa559bb4f83d5a7a270d5edaf507f9d5d9cf \
  https://github.com/protocolbuffers/protobuf/releases/download/v35.1/protoc-35.1-linux-aarch_64.zip /protoc.zip
FROM scratch AS zig-amd64
ADD --checksum=sha256:02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239 \
  https://ziglang.org/download/0.15.2/zig-x86_64-linux-0.15.2.tar.xz /zig.tar.xz
FROM scratch AS zig-arm64
ADD --checksum=sha256:958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f \
  https://ziglang.org/download/0.15.2/zig-aarch64-linux-0.15.2.tar.xz /zig.tar.xz

# Infrastructure clients are image-owned binaries, outside the persistent home.
FROM scratch AS kubectl-amd64
ADD --checksum=sha256:cfda68cba5848bc3b6c6135ae2f20ba2c78de20059f68789c090166d6abc3e2c \
  https://dl.k8s.io/release/v1.34.0/bin/linux/amd64/kubectl /kubectl
FROM scratch AS kubectl-arm64
ADD --checksum=sha256:00b182d103a8a73da7a4d11e7526d0543dcf352f06cc63a1fde25ce9243f49a0 \
  https://dl.k8s.io/release/v1.34.0/bin/linux/arm64/kubectl /kubectl
FROM scratch AS atmos-amd64
ADD --checksum=sha256:46be9914a4a6af1c3a680b11231a4b1a5bc512f4bf6f9acaf050c3f4e44ee5c9 \
  https://github.com/cloudposse/atmos/releases/download/v1.233.2/atmos_1.233.2_linux_amd64 /atmos
FROM scratch AS atmos-arm64
ADD --checksum=sha256:765226c8f8be4b586a80842b2f4c3f4cddd3b7932c9172a857a85f1b4fd01db8 \
  https://github.com/cloudposse/atmos/releases/download/v1.233.2/atmos_1.233.2_linux_arm64 /atmos
FROM scratch AS agy-amd64
ADD --checksum=sha256:7a29d559fed896471a846e067023eee84e4bed60654f1dd0c9e00f70671565eb --chmod=0644 \
  https://github.com/google-antigravity/antigravity-cli/releases/download/1.5.20/agy_cli_linux_x64.tar.gz /agy.tar.gz
FROM scratch AS agy-arm64
ADD --checksum=sha256:561694715657ff8d3e790fd723de0a5e8be624e95f8b839f171cbafdf334ab9b --chmod=0644 \
  https://github.com/google-antigravity/antigravity-cli/releases/download/1.5.20/agy_cli_linux_arm64.tar.gz /agy.tar.gz
FROM scratch AS opencode-amd64
ADD --checksum=sha256:66c939505a2f03124afbe472501be419ab12c41458563ae09932c8bc6aa5072e --chmod=0644 \
  https://github.com/anomalyco/opencode/releases/download/v2.6.6/opencode-linux-x64.tar.gz /opencode.tar.gz
FROM scratch AS opencode-arm64
ADD --checksum=sha256:503b9673ef2d38ff0ac9253388b9eb51a239d7d11af2fc8388d9872e0a67bba2 --chmod=0644 \
  https://github.com/anomalyco/opencode/releases/download/v2.6.6/opencode-linux-arm64.tar.gz /opencode.tar.gz
FROM scratch AS p10k-src
ADD --checksum=sha256:d8187d44b697b3a37a8c4896678b4380e717cbf2850179529358348780a2d3d7 --chmod=0644 \
  https://github.com/romkatv/powerlevel10k/archive/refs/tags/v1.20.0.tar.gz /p10k.tar.gz
FROM scratch AS gitstatusd-amd64
ADD --checksum=sha256:9633816e7832109e530c9e2532b11a1edae08136d63aa7e40246c0339b7db304 --chmod=0644 \
  https://github.com/romkatv/gitstatus/releases/download/v1.5.4/gitstatusd-linux-x86_64.tar.gz /gitstatusd.tar.gz
FROM scratch AS gitstatusd-arm64
ADD --checksum=sha256:32b57eb28bf6d80b280e4020a0045184f8ca897b20b570c12948aa6838673225 --chmod=0644 \
  https://github.com/romkatv/gitstatus/releases/download/v1.5.4/gitstatusd-linux-aarch64.tar.gz /gitstatusd.tar.gz
FROM kubectl-${TARGETARCH} AS workspace-kubectl
FROM atmos-${TARGETARCH} AS workspace-atmos
FROM agy-${TARGETARCH} AS workspace-agy
FROM opencode-${TARGETARCH} AS workspace-opencode
FROM gitstatusd-${TARGETARCH} AS workspace-gitstatusd
FROM sccache-${TARGETARCH} AS workspace-sccache

FROM sccache-${BUILDARCH} AS build-sccache
FROM protoc-${BUILDARCH} AS build-protoc
FROM zig-${BUILDARCH} AS build-zig

# The arm64 cw is cross-compiled natively on the build platform, never under
# emulation, to the same static musl form as the admitted amd64 asset.
FROM --platform=$BUILDPLATFORM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS cw-cross-compiler
COPY --from=build-protoc /protoc.zip /tmp/protoc.zip
COPY --from=build-sccache /sccache.tar.gz /tmp/sccache.tar.gz
COPY --from=build-zig /zig.tar.xz /tmp/zig.tar.xz
COPY images/workspace/debian.sources /etc/apt/sources.list.d/debian.sources
COPY images/base/apt-transport.conf /etc/apt/apt.conf.d/80-codewire-transport
COPY --chmod=0755 images/base/apt-get-with-retry /usr/local/sbin/apt-get-with-retry
# Every apt-get-with-retry RUN mounts the optional CI snapshot-cache secret and
# removes /var/lib/apt/lists, whose file names would carry the cache host.
RUN --mount=type=secret,id=codewire-apt-mirror,required=false \
    rm -f /etc/apt/sources.list && \
    apt-get-with-retry update && \
    grep -RqsF 'snapshot.debian.org/archive/debian/20261015T000000Z/' /etc/apt/sources.list.d && \
    ! grep -RqsE '(deb|security)\.debian\.org' /etc/apt/sources.list /etc/apt/sources.list.d && \
    apt-get-with-retry install -y --no-install-recommends unzip xz-utils && \
    rm -rf /var/lib/apt/lists/* && \
    unzip -q /tmp/protoc.zip -d /opt/protoc && \
    rm /tmp/protoc.zip && \
    test "$(/opt/protoc/bin/protoc --version)" = 'libprotoc 35.1' && \
    mkdir /tmp/sccache && \
    tar -xzf /tmp/sccache.tar.gz --strip-components=1 -C /tmp/sccache && \
    install -m 0755 /tmp/sccache/sccache /usr/local/bin/sccache && \
    rm -rf /tmp/sccache /tmp/sccache.tar.gz && \
    test "$(sccache --version)" = 'sccache 0.17.0' && \
    mkdir /opt/zig && \
    tar -xJf /tmp/zig.tar.xz --strip-components=1 -C /opt/zig && \
    rm /tmp/zig.tar.xz && \
    test "$(/opt/zig/zig version)" = '0.15.2'
ENV PROTOC=/opt/protoc/bin/protoc
ENV PATH="/opt/zig:${PATH}"
RUN test "$(rustc --version)" = 'rustc 1.100.0 (0ef1bc386 2026-11-09)' && \
    rustup target add --toolchain 1.100.0 aarch64-unknown-linux-musl && \
    cargo install --locked cargo-zigbuild --version 0.23.0 && \
    test "$(cargo-zigbuild --version)" = 'cargo-zigbuild 0.23.0'
COPY --chmod=0755 scripts/ci/images/run-rust-build.sh /usr/local/bin/codewire-rust-build

# The moving Go developer tools build on the build platform: Go cross-compiles
# for the image's architecture natively, so the arm64 image never compiles
# them under emulation. They still resolve @latest at image-build time (every
# builder bypasses this stage's cache, like workspace-floating-tools), and the
# build information Go embeds in each binary keeps them visible to the SBOM.
FROM --platform=$BUILDPLATFORM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS workspace-floating-go
SHELL ["/bin/bash", "-c"]
ARG BUILDARCH
ARG TARGETARCH
# The same checksum-verified Go archive workspace-foundation installs. Go
# installs a cross-compiled binary below bin/<goos>_<goarch>.
ARG GO_VERSION=1.27.4
RUN set -euo pipefail; \
    case "$BUILDARCH" in \
      amd64) go_sha=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;; \
      arm64) go_sha=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;; \
      *) echo "unsupported build architecture: $BUILDARCH" >&2; exit 1 ;; \
    esac; \
    case "$TARGETARCH" in \
      amd64|arm64) ;; \
      *) echo "unsupported workspace image architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-connrefused \
      "https://go.dev/dl/go${GO_VERSION}.linux-${BUILDARCH}.tar.gz" -o /tmp/go.tgz; \
    echo "${go_sha}  /tmp/go.tgz" | sha256sum -c -; \
    tar --no-same-owner -xzf /tmp/go.tgz -C /usr/local; \
    rm -f /tmp/go.tgz; \
    export GOPATH=/tmp/gopath GOCACHE=/tmp/gocache GOOS=linux GOARCH="$TARGETARCH" CGO_ENABLED=0; \
    /usr/local/go/bin/go install golang.org/x/tools/gopls@latest; \
    /usr/local/go/bin/go install github.com/hetznercloud/cli/cmd/hcloud@latest; \
    binaries=/tmp/gopath/bin; \
    [ "$TARGETARCH" = "$BUILDARCH" ] || binaries="$binaries/linux_$TARGETARCH"; \
    install -D -m 0755 "$binaries/gopls" /out/gopls; \
    install -D -m 0755 "$binaries/hcloud" /out/hcloud; \
    rm -rf /tmp/gopath /tmp/gocache

# tailscale and tailscaled, so a user can join their own tailnet in userspace
# mode (SPEC.md "A user's own tailnet", #5741). They ship but never start. An
# exact module version, which Go verifies against the checksum database; the
# builder reaches only the Go proxy and that database, not Tailscale's own
# download host. The version stamps are the ones Tailscale's build_dist.sh
# sets; without them a module build reports "-ERR-BuildInfo".
FROM --platform=$BUILDPLATFORM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS workspace-tailscale
SHELL ["/bin/bash", "-c"]
ARG BUILDARCH
ARG TARGETARCH
ARG GO_VERSION=1.27.4
ARG TAILSCALE_VERSION=1.104.7
RUN set -euo pipefail; \
    case "$BUILDARCH" in \
      amd64) go_sha=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;; \
      arm64) go_sha=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;; \
      *) echo "unsupported build architecture: $BUILDARCH" >&2; exit 1 ;; \
    esac; \
    case "$TARGETARCH" in \
      amd64|arm64) ;; \
      *) echo "unsupported workspace image architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-connrefused \
      "https://go.dev/dl/go${GO_VERSION}.linux-${BUILDARCH}.tar.gz" -o /tmp/go.tgz; \
    echo "${go_sha}  /tmp/go.tgz" | sha256sum -c -; \
    tar --no-same-owner -xzf /tmp/go.tgz -C /usr/local; \
    rm -f /tmp/go.tgz; \
    export GOPATH=/tmp/gopath GOCACHE=/tmp/gocache GOOS=linux GOARCH="$TARGETARCH" CGO_ENABLED=0 \
      GOFLAGS=-trimpath GONOSUMDB= GOPRIVATE= GOSUMDB=sum.golang.org; \
    /usr/local/go/bin/go install \
      -ldflags="-X tailscale.com/version.longStamp=${TAILSCALE_VERSION} -X tailscale.com/version.shortStamp=${TAILSCALE_VERSION}" \
      "tailscale.com/cmd/tailscale@v${TAILSCALE_VERSION}" \
      "tailscale.com/cmd/tailscaled@v${TAILSCALE_VERSION}"; \
    binaries=/tmp/gopath/bin; \
    [ "$TARGETARCH" = "$BUILDARCH" ] || binaries="$binaries/linux_$TARGETARCH"; \
    install -D -m 0755 "$binaries/tailscale" /out/tailscale; \
    install -D -m 0755 "$binaries/tailscaled" /out/tailscaled; \
    rm -rf /tmp/gopath /tmp/gocache

# Metal V2 sandboxes boot directly from this baked cw binary (including inline
# vsock bind and initial WorkspaceAccess grant fetch; #8109, #8707), so changes
# to hosted daemon startup require refreshing this image definition.
FROM scratch AS codewire-verified-cw

FROM scratch AS cw-builder-amd64
COPY --from=codewire-verified-cw --chown=0:0 --chmod=0555 /cw /out/cw
COPY --from=codewire-verified-cw --chown=0:0 --chmod=0444 /provenance.json /out/provenance/provenance.json

# Only amd64 receives the separately admitted static startup asset and its
# provenance. arm64 cross-compiles the same static musl target from source.
FROM cw-cross-compiler AS cw-builder-arm64
ARG CODEWIRE_RUST_PROFILE=runtime
# Cargo's job count, set on the trusted BuildKit builder to fit its memory
# (scripts/ci/setup/trusted-buildkit.sh); empty means Cargo's default.
ARG CARGO_BUILD_JOBS
ARG CODEWIRE_SCCACHE_MODE=disabled
ARG SCCACHE_BUCKET
ARG SCCACHE_ENDPOINT
ARG CODEWIRE_SCCACHE_PREFIX

# The source tree stays read-only and is never copied into an image layer. Cargo
# owns normal/build dependency closure; only the resulting cw binary crosses
# into the final stage. Persistent target and Zig cache mounts keep third-party
# crates and Zig's musl sysroot warm across builds while codewire-rust-build
# clears Codewire's own workspace outputs before every build (#7840).
RUN --mount=type=bind,target=/src,readonly \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,id=codewire-workspace-sccache-v1,target=/var/cache/sccache,sharing=shared \
    --mount=type=cache,id=codewire-workspace-arm64-target-v1,target=/tmp/cargo-target,sharing=locked \
    --mount=type=cache,id=codewire-workspace-arm64-zig-cache-v1,target=/var/cache/zig,sharing=shared \
    --mount=type=secret,id=aws_shared_credentials \
    SCCACHE_BASEDIRS=/src \
    ZIG_GLOBAL_CACHE_DIR=/var/cache/zig \
    CODEWIRE_PREPARE_CARGO_TARGET=/tmp/cargo-target \
    CODEWIRE_PREPARE_CARGO_TARGET_TRIPLE=aarch64-unknown-linux-musl \
    CODEWIRE_PREPARE_CARGO_TARGET_SRC=/src \
    codewire-rust-build cargo zigbuild --manifest-path /src/Cargo.toml --locked --profile "$CODEWIRE_RUST_PROFILE" \
      --target aarch64-unknown-linux-musl -p codewire-cli-bin --bin cw --target-dir /tmp/cargo-target && \
    mkdir -p /out/provenance && \
    install -D -m 0755 "/tmp/cargo-target/aarch64-unknown-linux-musl/$CODEWIRE_RUST_PROFILE/cw" /out/cw

FROM cw-builder-${TARGETARCH} AS cw-builder

# Prepare the loopback SSH acceptance target once, at image-build time. Extract
# signed, version-pinned packages without executing maintainer scripts: this
# neither enables a system SSH service nor creates image-wide host keys.
FROM ${BASE_IMAGE_REF} AS stock-ssh-fixture
# OCI image configs do not carry the base SHELL; never inherit it.
SHELL ["/bin/bash", "-c"]
USER root
ARG TARGETARCH
RUN --mount=type=secret,id=codewire-apt-mirror,required=false \
    set -euo pipefail; \
    test "$(dpkg --print-architecture)" = "$TARGETARCH"; \
    grep -RqsF 'snapshot.ubuntu.com/ubuntu/20261218T000000Z/' /etc/apt/sources.list.d; \
    ! grep -RqsE '(archive|security|ports)\.ubuntu\.com' /etc/apt/sources.list /etc/apt/sources.list.d; \
    apt-get-with-retry -o APT::Update::Error-Mode=any update; \
    install -d -m 0755 /packages /out; \
    cd /packages; \
    apt-get-with-retry download openssh-server=1:9.6p1-3ubuntu13.20 libwrap0=7.6.q-33; \
    rm -rf /var/lib/apt/lists/*; \
    packages=(*.deb); test "${#packages[@]}" = 2; \
    for package in "${packages[@]}"; do \
      identity="$(dpkg-deb --show --showformat='${Package} ${Version} ${Architecture}' "$package")"; \
      case "$identity" in \
        "openssh-server 1:9.6p1-3ubuntu13.20 $TARGETARCH"|"libwrap0 7.6.q-33 $TARGETARCH") ;; \
        *) echo 'unexpected SSH fixture package identity' >&2; exit 1 ;; \
      esac; \
      dpkg-deb --extract "$package" /out; \
    done; \
    test -x /out/usr/sbin/sshd; \
    host_keys="$(find /out -name 'ssh_host_*' -print -quit)"; test -z "$host_keys"; \
    chown -R root:root /out; chmod -R go-w /out

FROM ${BASE_IMAGE_REF} AS workspace-base-tools
# OCI image configs do not carry the base SHELL; never inherit it.
SHELL ["/bin/bash", "-c"]
USER root
ARG TARGETARCH
COPY --from=workspace-kubectl --chmod=0755 /kubectl /usr/local/bin/kubectl
COPY --from=workspace-atmos --chmod=0755 /atmos /usr/local/bin/atmos
COPY --from=workspace-sccache /sccache.tar.gz /tmp/sccache.tar.gz
RUN mkdir /tmp/sccache && \
    tar -xzf /tmp/sccache.tar.gz --strip-components=1 -C /tmp/sccache && \
    install -m 0755 /tmp/sccache/sccache /usr/local/bin/sccache && \
    rm -rf /tmp/sccache /tmp/sccache.tar.gz && \
    kubectl version --client && atmos version && \
    test "$(sccache --version)" = 'sccache 0.17.0'
ARG NODE_VERSION=22.23.4
ARG GO_VERSION=1.27.4

# Node and Go are direct, checksum-verified upstream archives on both supported
# architectures. Unknown architectures fail closed.
RUN set -euo pipefail; \
    case "$TARGETARCH" in \
      amd64) \
        node_arch=x64; \
        node_sha=b8492284c76a54baf58d61668dd0e41ee0fc98adabf9503d30f05d08f55b4406; \
        go_sha=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840 ;; \
      arm64) \
        node_arch=arm64; \
        node_sha=f7a1e486dbc8b286847815b477d4fb5e9fb963ed4489c3e1588853d685f589f9; \
        go_sha=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92 ;; \
      *) echo "unsupported workspace image architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-connrefused \
      "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.gz" \
      -o /tmp/node.tgz; \
    echo "${node_sha}  /tmp/node.tgz" | sha256sum -c -; \
    tar --no-same-owner -xzf /tmp/node.tgz -C /usr/local --strip-components=1; \
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-connrefused \
      "https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz" -o /tmp/go.tgz; \
    echo "${go_sha}  /tmp/go.tgz" | sha256sum -c -; \
    tar --no-same-owner -xzf /tmp/go.tgz -C /usr/local; \
    rm -f /tmp/node.tgz /tmp/go.tgz; \
    node --version; npm --version; /usr/local/go/bin/go version

ENV PATH="/usr/local/go/bin:/home/codewire/go/bin:${PATH}"
ENV GOPATH="/home/codewire/go"

# Codex's Linux sandbox runs commands through the system bubblewrap on PATH;
# without it Codex warns at startup and falls back to its bundled copy.
# ncurses-term and kitty-terminfo are the terminfo entries of the terminals
# people connect from (alacritty, foot, wezterm, kitty and many more), so
# `clear`, vim and full-screen programs work over `cw shell` as over ssh;
# ncurses-base alone knows little beyond xterm, screen and tmux.
RUN --mount=type=secret,id=codewire-apt-mirror,required=false \
    apt-get-with-retry update && apt-get-with-retry install -y --no-install-recommends \
      bubblewrap=0.9.0-1ubuntu0.3 \
      file gdb kitty-terminfo ncurses-term pipx pkg-config python3-full python3-venv strace zsh && \
    rm -rf /var/lib/apt/lists/*

# The protoc CI pins, for the image's own platform. Ubuntu's protobuf-compiler
# (3.21) cannot compile this repository's protos, which use debug_redact.
RUN --mount=type=bind,from=protoc-amd64,source=/protoc.zip,target=/tmp/protoc-amd64.zip \
    --mount=type=bind,from=protoc-arm64,source=/protoc.zip,target=/tmp/protoc-arm64.zip \
    unzip -q "/tmp/protoc-${TARGETARCH}.zip" -d /opt/protoc && \
    chmod -R a+rX /opt/protoc && \
    test "$(/opt/protoc/bin/protoc --version)" = 'libprotoc 35.1'
ENV PATH="/opt/protoc/bin:${PATH}" PROTOC=/opt/protoc/bin/protoc

RUN mkdir -p /home/codewire/go /home/codewire/.npm-global && \
    chown -R codewire:codewire /home/codewire/go /home/codewire/.npm-global

# Persistent storage covers the home, so keep the pinned Rust payload in the
# image. The binary/dispatcher are image-managed; normal Rustup toolchain and
# component commands can write the fallback store as codewire. User Rustup
# homes and explicitly selected stores remain authoritative.
COPY --from=cw-toolchain --chown=0:0 /usr/local/cargo/bin/ /opt/codewire/rust/cargo/bin/
COPY --from=cw-toolchain --chown=codewire:codewire /usr/local/rustup/ /opt/codewire/rust/rustup/
COPY --chown=0:0 --chmod=0755 images/workspace/rust/rustup /opt/codewire/rust/bin/rustup
RUN for proxy in /opt/codewire/rust/cargo/bin/*; do \
      name="${proxy##*/}"; \
      [ "$name" = rustup ] || ln -s rustup "/opt/codewire/rust/bin/$name"; \
    done && \
    chmod -R go-w /opt/codewire/rust/cargo /opt/codewire/rust/bin /opt/codewire/rust/rustup

# The package managers are exact pins: npm also installs the shipped agents
# below. Bun is an exact, checksum-verified release: 1.4.4 fixes the Brotli
# decoder out-of-bounds write (CVE-2026-111497). Keeping these pinned tools in
# the cached base stage avoids re-downloading and re-exporting them on every
# cw-only support build.
ARG BUN_VERSION=1.4.4
RUN set -euo pipefail; \
    NPM_CONFIG_PREFIX=/usr/local npm install -g --ignore-scripts npm@12.2.0 pnpm@12.9.0 yarn@1.22.22; \
    ln -s ../lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js /usr/local/bin/node-gyp; \
    node-gyp --version; \
    npm cache clean --force; \
    case "$TARGETARCH" in \
      amd64) bun_arch=x64; bun_sha=bf8ccbfb2b0b80159e0f9a6d15c55317add8077534dbc6130a3edb52fccb395c ;; \
      arm64) bun_arch=aarch64; bun_sha=baa6bb36f51d6e58561e02bbea825038a9df454f673d6d776e8bbf86f8c7850e ;; \
      *) echo "unsupported workspace image architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-connrefused \
      "https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/bun-linux-${bun_arch}.zip" \
      -o /tmp/bun.zip; \
    echo "${bun_sha}  /tmp/bun.zip" | sha256sum -c -; \
    unzip -q -j /tmp/bun.zip "bun-linux-${bun_arch}/bun" -d /tmp/bun; \
    install -m 0755 /tmp/bun/bun /usr/local/bin/bun; \
    ln -s bun /usr/local/bin/bunx; \
    rm -rf /tmp/bun.zip /tmp/bun; \
    test "$(bun --version)" = "$BUN_VERSION"

USER codewire
ENV CARGO_HOME="/home/codewire/.cargo"
# User installations persist in the mounted home and take precedence over the
# shipped agents. Image configuration, not a hidden ~/.npmrc, selects their
# npm prefix. npm's install-script policy is left at its default, so project
# and user installs behave like stock npm; only the shipped agents' own install
# below runs under a strict allowlist. The upgrade commands of shipped agents
# that would update in place come next.
ENV NPM_CONFIG_PREFIX="/home/codewire/.npm-global"
ENV PATH="/home/codewire/.npm-global/bin:/home/codewire/.local/bin:/opt/codewire/agents/upgrade:/opt/codewire/agents/npm/bin:/opt/codewire/agents/bin:${CARGO_HOME}/bin:/opt/codewire/rust/bin:${PATH}"

RUN cargo --version && rustc --version && rustfmt --version && cargo clippy --version

# Checksum-pinned and lockfile-pinned coding agents install in their own cached
# stage, as codewire, so npm's script allowlist runs unprivileged and unchanged
# agent pins stay cached across cw-only support builds. The workspace foundation
# copies the result once, owned by root: a recursive chown in the image itself
# rewrote every agent file into a second layer (owner, 2026-11-12, #3013).
FROM workspace-base-tools AS workspace-pinned-agents
USER root
RUN mkdir -p /opt/codewire/agents/npm/lib /opt/codewire/agents/npm/bin \
      /opt/codewire/agents/antigravity /opt/codewire/agents/opencode && \
    chown -R codewire:codewire /opt/codewire/agents
USER codewire
# Antigravity CLI (agy) is a standalone native binary fetched by exact SHA-256
# above (#4341). Verify the single expected archive entry before extracting so
# no extra files enter /opt/codewire/agents/antigravity.
RUN --mount=type=bind,from=workspace-agy,source=/agy.tar.gz,target=/tmp/agy.tar.gz,readonly \
    test "$(tar -tzf /tmp/agy.tar.gz)" = 'antigravity' && \
    tar -xzf /tmp/agy.tar.gz -C /tmp antigravity && \
    install -m 0755 /tmp/antigravity /opt/codewire/agents/antigravity/agy && \
    rm -f /tmp/antigravity && \
    test "$(/opt/codewire/agents/antigravity/agy --version)" = '1.5.20'
# OpenCode CLI is a standalone native binary fetched by exact SHA-256 above.
# Verify the single expected archive entry before extracting so no extra files
# enter /opt/codewire/agents/opencode.
RUN --mount=type=bind,from=workspace-opencode,source=/opencode.tar.gz,target=/tmp/opencode.tar.gz,readonly \
    test "$(tar -tzf /tmp/opencode.tar.gz)" = 'opencode' && \
    tar -xzf /tmp/opencode.tar.gz -C /tmp opencode && \
    install -m 0755 /tmp/opencode /opt/codewire/agents/opencode/opencode && \
    rm -f /tmp/opencode && \
    test "$(/opt/codewire/agents/opencode/opencode --version)" = 'opencode v2.6.6'
# Seed coding agents from the exact versions accepted by the workspace image
# contract, outside the persistent home mount. Interactive users can install
# newer versions into their own prefix without sudo; PATH gives those versions
# precedence. No startup installer or image-home copy is needed.
# npm ci installs the reviewed lockfile, every transitive version included, in
# the layout of a global install. Its allowScripts policy runs only the
# postinstalls of Claude's and Amp's official packages, which place their
# native binaries, and fails on any other unreviewed lifecycle script. The user's global npm
# configuration does not apply to this project install. Only the agents'
# own commands are linked.
RUN --mount=type=bind,source=images/workspace/agents,target=/tmp/codewire-agents,readonly \
    cp /tmp/codewire-agents/package.json /tmp/codewire-agents/package-lock.json \
      /opt/codewire/agents/npm/lib/ && \
    cd /opt/codewire/agents/npm/lib && \
    env -u NPM_CONFIG_PREFIX \
      npm ci --strict-allow-scripts --no-audit --no-fund && \
    npm cache clean --force && \
    for agent in amp claude codex gemini kimi pi; do \
      ln -s "../lib/node_modules/.bin/$agent" "/opt/codewire/agents/npm/bin/$agent"; \
    done && \
    chmod -R go-w /opt/codewire/agents

# All pinned OS, desktop, browser, tailnet, systemd, and locked agent layers
# live in workspace-foundation, ABOVE the uncached floating stages, so cw-only
# support builds reuse these multi-GiB layers from BuildKit cache and Harbor
# instead of re-installing, re-compressing, and re-pushing them (#6989).
FROM workspace-base-tools AS workspace-foundation
ARG TARGETARCH

# Claude Code fills the terminal, its input box on the bottom rows, as with
# `"tui": "fullscreen"` (#4332); its default draws inline below the output.
# The home is a persistent mount, so this lives in the image. The variable
# outranks Claude's own "tui" setting; `unset CLAUDE_CODE_NO_FLICKER` in a
# shell's rc file restores the inline renderer.
ENV CLAUDE_CODE_NO_FLICKER=1

USER root
# The home is a persistent mount, so interactive shell settings live in the image.
ENV SHELL=/bin/zsh
RUN usermod -s /bin/zsh codewire && \
    printf '\n%s\nset +h\n' \
      '# Find commands on PATH every time, so an agent CLI updated in this shell runs at once.' \
      >>/etc/bash.bashrc && \
    install -d -m 0755 /etc/profile.d && \
    printf '%s\n' \
      '# Source Codewire projected sandbox environment when present.' \
      'if [ -r /codewire/run/env.sh ]; then' \
      '  . /codewire/run/env.sh' \
      'fi' \
      >/etc/profile.d/90-codewire-env.sh && \
    chmod 0644 /etc/profile.d/90-codewire-env.sh && \
    printf '\n%s\n%s\n%s\n%s\n' \
      '# Source Codewire projected sandbox environment when present.' \
      'if [ -r /codewire/run/env.sh ]; then' \
      '  . /codewire/run/env.sh' \
      'fi' \
      >>/etc/bash.bashrc
# Powerlevel10k and its pre-installed gitstatusd binary live outside the
# persistent home mount so interactive zsh works without runtime downloads,
# wizard hijacks, or Nerd Font glyphs (the web terminal uses Geist Mono).
COPY --chown=0:0 --chmod=0644 images/workspace/zsh/p10k.zsh /etc/zsh/p10k.zsh
RUN --mount=type=bind,from=p10k-src,source=/p10k.tar.gz,target=/tmp/p10k.tar.gz,readonly \
    --mount=type=bind,from=workspace-gitstatusd,source=/gitstatusd.tar.gz,target=/tmp/gitstatusd.tar.gz,readonly \
    --mount=type=bind,source=images/workspace/zsh,target=/tmp/codewire-zsh,readonly \
    set -euo pipefail; \
    case "$TARGETARCH" in \
      amd64) gs_entry=gitstatusd-linux-x86_64 ;; \
      arm64) gs_entry=gitstatusd-linux-aarch64 ;; \
      *) echo "unsupported workspace image architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    install -d -m 0755 /opt/codewire/powerlevel10k; \
    tar --no-same-owner -xzf /tmp/p10k.tar.gz --strip-components=1 -C /opt/codewire/powerlevel10k; \
    test "$(tar -tzf /tmp/gitstatusd.tar.gz)" = "$gs_entry"; \
    install -d -m 0755 /opt/codewire/powerlevel10k/gitstatus/usrbin; \
    tar --no-same-owner -xzf /tmp/gitstatusd.tar.gz -C /tmp "$gs_entry"; \
    install -m 0755 "/tmp/$gs_entry" /opt/codewire/powerlevel10k/gitstatus/usrbin/gitstatusd; \
    rm -f "/tmp/$gs_entry"; \
    chown -R root:root /opt/codewire/powerlevel10k; \
    chmod -R go-w /opt/codewire/powerlevel10k; \
    test "$(/opt/codewire/powerlevel10k/gitstatus/usrbin/gitstatusd --version)" = 'v1.5.4'; \
    printf '\n' >>/etc/zsh/zshenv; \
    cat /tmp/codewire-zsh/zshenv >>/etc/zsh/zshenv; \
    printf '\n' >>/etc/zsh/zprofile; \
    cat /tmp/codewire-zsh/zprofile >>/etc/zsh/zprofile; \
    printf '\n' >>/etc/zsh/zshrc; \
    cat /tmp/codewire-zsh/zshrc >>/etc/zsh/zshrc; \
    install -d -m 0755 /usr/share/zsh/scripts; \
    printf '%s\n' '# Disabled in Codewire workspaces: /etc/zsh/zshrc provides interactive defaults.' >/usr/share/zsh/scripts/newuser; \
    chmod 0644 /usr/share/zsh/scripts/newuser
# The shipped agents are image content outside the persistent home. Keep them
# read-only, so no self-updater writes a copy that the next restart discards.
# Codex and Gemini update into the home's npm prefix themselves; pi, Kimi Code,
# Amp and aider reach the home through their upgrade wrappers, and Claude Code's
# wrapper installs its native, self-updating build in the home on first use.
COPY --from=workspace-pinned-agents --chown=0:0 /opt/codewire/agents/ /opt/codewire/agents/
COPY --chmod=0755 images/workspace/agent-upgrade/ /opt/codewire/agents/upgrade/
# Pre-seed Antigravity CLI (`agy`) defaults so first launch skips color scheme,
# onboarding, and workspace-trust prompts even before daemon token sync or in
# standalone containers.
RUN install -d -m 0700 /etc/skel/.gemini /etc/skel/.gemini/antigravity-cli && \
    printf '%s\n' '{"colorScheme":"colorblind-friendly dark","consumerOnboardingComplete":true,"enterpriseOnboardingComplete":true,"trustedWorkspaces":["/workspace","/home/codewire"]}' \
      >/etc/skel/.gemini/antigravity-cli/settings.json && \
    chmod 0600 /etc/skel/.gemini/antigravity-cli/settings.json && \
    install -d -m 0700 -o codewire -g codewire /home/codewire/.gemini /home/codewire/.gemini/antigravity-cli && \
    install -m 0600 -o codewire -g codewire /etc/skel/.gemini/antigravity-cli/settings.json /home/codewire/.gemini/antigravity-cli/settings.json
# A hosted Sandbox is Ready before its pod-local Docker daemon listens, so
# `docker` waits, bounded, for that socket and then runs the real CLI
# unchanged (Program #2238). Plugins are found in their usual directories.
RUN install -d -m 0755 /usr/local/libexec/codewire && \
    mv /usr/local/bin/docker /usr/local/libexec/codewire/docker
COPY --chown=0:0 --chmod=0755 images/workspace/docker-cli/docker /usr/local/bin/docker
RUN docker --version

# An environment's desktop (docs/dev/SANDBOX-DESKTOP.md). The layer is inert:
# no package here starts a service, and only the environment daemon runs the
# launcher. The XFCE parts are named one by one because the xfce4 metapackage
# also brings an audio plugin and its sound server. It sits in the cached
# foundation before floating tools and `cw`, which change frequently.
RUN --mount=type=secret,id=codewire-apt-mirror,required=false \
    apt-get-with-retry update && apt-get-with-retry install -y --no-install-recommends \
      tigervnc-standalone-server=1.13.1+dfsg-2build2 tigervnc-common=1.13.1+dfsg-2build2 \
      tigervnc-tools=1.13.1+dfsg-2build2 \
      xfce4-session=4.18.3-1build2 \
      xfwm4 xfce4-panel xfdesktop4 xfce4-settings xfconf thunar xfce4-terminal \
      adwaita-icon-theme dbus-x11 debian-archive-keyring fonts-dejavu-core libnss3-tools librsvg2-common \
      scrot x11-xserver-utils xdotool && \
    rm -rf /var/lib/apt/lists/*
COPY --chown=0:0 --chmod=0755 images/workspace/desktop/ /opt/codewire/desktop/
COPY --chown=0:0 --chmod=0755 images/workspace/desktop-theme/ /usr/share/themes/

# The image's browser: Debian's open-source Chromium, signed by Debian and
# taken from a dated snapshot. Ubuntu ships only a stub for another packaging
# system. The Debian source is configured for this step alone, with every
# package but Chromium and the two libraries Ubuntu lacks pinned out, so
# nothing else can come from it and the finished image knows only Ubuntu's
# archive. Its setuid sandbox helper is a separate package and is not
# installed: Chromium uses the kernel's unprivileged namespaces, or it does
# not start.
RUN --mount=type=secret,id=codewire-apt-mirror,required=false \
    --mount=type=bind,source=images/workspace/chromium,target=/tmp/codewire-chromium,readonly \
    install -m 0644 /tmp/codewire-chromium/debian.sources /etc/apt/sources.list.d/codewire-chromium.sources && \
    install -m 0644 /tmp/codewire-chromium/debian.preferences /etc/apt/preferences.d/codewire-chromium && \
    apt-get-with-retry update && apt-get-with-retry install -y --no-install-recommends \
      chromium=156.0.8078.79-1~deb12u1 chromium-common=156.0.8078.79-1~deb12u1 \
      libdav1d6=1.0.0-2+deb12u1 libjpeg62-turbo=1:2.1.5-2 && \
    install -D -m 0644 /tmp/codewire-chromium/flags /etc/chromium.d/codewire && \
    rm -f /etc/apt/sources.list.d/codewire-chromium.sources /etc/apt/preferences.d/codewire-chromium && \
    rm -rf /var/lib/apt/lists/* && \
    test -z "$(find /usr/lib/chromium -perm /6000 -print -quit)" && chromium --version
RUN install -d -m 0755 /etc/firefox /etc/firefox/policies
COPY --chown=0:0 --chmod=0644 images/workspace/firefox/policies.json /etc/firefox/policies/policies.json

# A user's own tailnet (#5741): the binaries only. Nothing in the image starts
# tailscaled; the user runs it in userspace mode, as docs/journeys/own-tailnet.md
# shows.
COPY --from=workspace-tailscale --chown=0:0 --chmod=0755 /out/ /usr/local/bin/
RUN tailscale version && tailscaled --version

# systemd inside the workspace image (docs/dev/SYSTEMD-WORKSPACE.md, #5638).
# On `standard` workspaces guest init boots `/sbin/init` as container PID 1
# and masks `codewire-daemon.service`; on `commodity`, confidential, Kind, and
# local VMs the container keeps `USER codewire` and its normal entrypoint so
# the systemd layer stays inert.
RUN --mount=type=secret,id=codewire-apt-mirror,required=false \
    apt-get-with-retry update && apt-get-with-retry install -y --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd && \
    rm -rf /var/lib/apt/lists/* && \
    systemctl mask \
      console-getty.service getty.target systemd-firstboot.service systemd-initctl.socket \
      apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer \
      e2scrub_all.timer fstrim.timer motd-news.timer \
      systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service && \
    : > /etc/machine-id && \
    systemctl set-default multi-user.target && \
    ldconfig && touch /etc/.updated /var/.updated && \
    install -d -m 0755 /var/lib/systemd/linger /etc/systemd/system.conf.d /etc/systemd/user.conf.d && \
    : > /var/lib/systemd/linger/codewire
COPY --chown=0:0 --chmod=0644 images/workspace/systemd/stop-timeout.conf /etc/systemd/system.conf.d/10-codewire-stop-timeout.conf
COPY --chown=0:0 --chmod=0644 images/workspace/systemd/stop-timeout.conf /etc/systemd/user.conf.d/10-codewire-stop-timeout.conf
COPY --chown=0:0 --chmod=0755 images/workspace/systemd/codewire-daemon-run /usr/local/libexec/codewire/codewire-daemon-run
COPY --chown=0:0 --chmod=0644 images/workspace/systemd/codewire-daemon.service /etc/systemd/system/codewire-daemon.service
RUN systemctl enable codewire-daemon.service && \
    systemd-analyze verify /etc/systemd/system/codewire-daemon.service
ENV container=oci

COPY --from=stock-ssh-fixture /out/ /opt/codewire/fixtures/openssh/
USER codewire

# Every actual workspace builder bypasses this named stage. Floating developer
# tools refresh even when the compiler and foundation layers came from cache.
FROM workspace-foundation AS workspace-floating-tools
# Moving convenience channels intentionally resolve at image-build time. Their
# result remains visible to the SBOM and is identified by the immutable output
# image digest.
USER codewire
COPY --from=workspace-floating-go --chown=codewire:codewire /out/ /home/codewire/go/bin/
RUN gopls version && hcloud version && \
    pipx install poetry && \
    pipx install uv

# Floating coding agent (aider-chat) installs in its own uncached stage, as
# codewire, in parallel with workspace-floating-tools and workspace-floating-go,
# and reaches the workspace once, owned by root.
FROM workspace-base-tools AS workspace-agents
USER root
RUN mkdir -p /opt/codewire/agents/pipx /opt/codewire/agents/bin && \
    chown -R codewire:codewire /opt/codewire/agents
USER codewire
RUN PIPX_HOME=/opt/codewire/agents/pipx PIPX_BIN_DIR=/opt/codewire/agents/bin pipx install aider-chat && \
    chmod -R go-w /opt/codewire/agents

FROM workspace-floating-tools AS workspace
USER root
ARG TARGETARCH
COPY --from=workspace-agents --chown=0:0 /opt/codewire/agents/ /opt/codewire/agents/

# Build stages install only from the dated Ubuntu snapshot for reproducibility;
# switch the final runtime image to Ubuntu's standard signed Noble archives so
# live `apt-get update` is not throttled by snapshot.ubuntu.com and receives
# current security updates.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) \
        printf '%s\n' \
          'Types: deb' \
          'URIs: http://archive.ubuntu.com/ubuntu/' \
          'Suites: noble noble-updates noble-backports' \
          'Components: main restricted universe multiverse' \
          'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
          '' \
          'Types: deb' \
          'URIs: http://security.ubuntu.com/ubuntu/' \
          'Suites: noble-security' \
          'Components: main restricted universe multiverse' \
          'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
          > /etc/apt/sources.list.d/ubuntu.sources ;; \
      arm64) \
        printf '%s\n' \
          'Types: deb' \
          'URIs: http://ports.ubuntu.com/ubuntu-ports/' \
          'Suites: noble noble-updates noble-backports noble-security' \
          'Components: main restricted universe multiverse' \
          'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
          > /etc/apt/sources.list.d/ubuntu.sources ;; \
      *) echo "unsupported workspace image architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    chmod 0644 /etc/apt/sources.list.d/ubuntu.sources; \
    rm -rf /var/lib/apt/lists/*

# Keep the source-built CLI after the moving developer tools. The final image proves
# and exposes the exact binary built from this source tree.
COPY --from=cw-builder --chown=0:0 --chmod=0555 /out/cw /usr/local/bin/cw
COPY --from=cw-builder --chown=0:0 /out/provenance/ /usr/local/share/codewire/cw-runtime/
RUN /usr/local/bin/cw --version

# Fail the build if /opt/codewire/rust has any group/world-writable entry or if
# any directory, executable, or shared library on default PATH or toolchain
# prefixes is world-writable.
RUN set -euo pipefail; \
    bad_rust="$(find /opt/codewire/rust -xdev \( -type f -o -type d \) -perm /022 -print -quit)"; \
    if [ -n "$bad_rust" ]; then \
      echo "unexpected group/world-writable Rust toolchain path: $bad_rust" >&2; \
      exit 1; \
    fi; \
    roots=(); seen=:; \
    IFS=: read -r -a path_dirs <<<"$PATH"; \
    for dir in "${path_dirs[@]}" /opt/codewire/rust /opt/protoc /usr/local/go /usr/local/lib /usr/lib; do \
      [ -n "$dir" ] && [ -d "$dir" ] || continue; \
      resolved="$(readlink -f "$dir")"; \
      case "$seen" in *:"$resolved":*) continue ;; esac; \
      seen="${seen}${resolved}:"; \
      roots+=("$resolved"); \
    done; \
    bad_ww="$(find "${roots[@]}" -xdev \( -type d -perm -0002 -o -type f -perm -0002 \( -perm /111 -o -name '*.so' -o -name '*.so.*' \) \) -print -quit)"; \
    if [ -n "$bad_ww" ]; then \
      echo "unexpected world-writable PATH or toolchain entry: $bad_ww" >&2; \
      exit 1; \
    fi

USER codewire
