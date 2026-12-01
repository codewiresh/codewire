# The Windows x86_64 cw.exe release cross-compilation on the trusted BuildKit
# builder (#6797). build-cw-windows.sh submits this export target through
# cw-release-windows.hcl and verifies what comes back.
#
# The main context is a credential-free clone of exactly the selected source
# commit, .git included: cw-release-windows-build.sh binds the source with git,
# so cw-release-windows.Dockerfile.dockerignore admits everything and overrides
# the source's own .dockerignore. The named context workflow-scripts is the
# workflow ref's scripts/ tree.
#
# Everything runs on linux/amd64: rustc, cargo, nasm (for aws-lc-sys's Windows
# x86-64 COFF assembly) and zig, which cross-links x86_64-pc-windows-gnu
# cleanly via `cargo zigbuild`. No stage executes a non-linux/amd64 binary, so
# nothing here needs emulation.

FROM codewire-rust-base AS cw-release-windows-tools
ARG ZIG_VERSION
ARG ZIG_X86_64_LINUX_SHA256
ARG CARGO_ZIGBUILD_VERSION
ARG TOOLS_CARGO_BUILD_JOBS
# rust-base carries Rust 1.100.0 and protoc 35.1 at their pins. The Windows
# target, components rust-toolchain.toml names, and pinned Bookworm nasm are
# installed here, so the build stage never reaches rustup's or Debian's network.
RUN set -eu; \
    test -n "$ZIG_VERSION" && test -n "$ZIG_X86_64_LINUX_SHA256" && test -n "$CARGO_ZIGBUILD_VERSION"; \
    rustup target add x86_64-pc-windows-gnu; \
    rustup component add clippy rustfmt; \
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
      --retry 5 --retry-all-errors --connect-timeout 20 \
      --output /tmp/nasm.deb 'https://deb.debian.org/debian/pool/main/n/nasm/nasm_2.16.01-1_amd64.deb'; \
    echo '0180693ad5d2da8b36e7d73b9b596dc3e9f900238e3de699976c0576875b878f  /tmp/nasm.deb' | sha256sum -c -; \
    dpkg-deb --extract /tmp/nasm.deb /tmp/nasm; \
    install -Dm0755 /tmp/nasm/usr/bin/nasm /opt/nasm/bin/nasm; \
    install -Dm0644 /tmp/nasm/usr/share/doc/nasm/copyright /opt/nasm/share/doc/nasm/copyright; \
    rm -rf /tmp/nasm.deb /tmp/nasm; \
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
    test "$(/opt/nasm/bin/nasm -version)" = 'NASM version 2.16.01'; \
    test "$(/opt/zig/zig version)" = "$ZIG_VERSION"; \
    test "$(/opt/cargo-zigbuild/bin/cargo-zigbuild --version)" = "cargo-zigbuild $CARGO_ZIGBUILD_VERSION"; \
    test "$(rustup target list --installed | LC_ALL=C sort | tr '\n' ' ')" = \
      'x86_64-pc-windows-gnu x86_64-unknown-linux-gnu '
ENV PATH="/opt/nasm/bin:/opt/zig:/opt/cargo-zigbuild/bin:${PATH}"

FROM cw-release-windows-tools AS cw-release-windows-source
COPY . /src

FROM cw-release-windows-source AS cw-release-build-x86_64-pc-windows-gnu
ARG CW_RELEASE_VERSION
ARG CW_RELEASE_SOURCE_SHA
ARG CW_RELEASE_TARGET_CACHE
ARG CARGO_BUILD_JOBS
ARG CARGO_HTTP_TIMEOUT=20
ARG CARGO_NET_RETRY=5
ENV CW_RELEASE_TARGET=x86_64-pc-windows-gnu
# Isolated per-target caches so this compile runs side by side with the Linux
# builds and never shares a locked mount with them.
RUN --mount=type=bind,from=workflow-scripts,target=/workflow/scripts \
    --mount=type=cache,id=cw-release-cargo-registry-x86_64-pc-windows-gnu,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=cw-release-cargo-git-x86_64-pc-windows-gnu,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=cw-release-target-x86_64-pc-windows-gnu,target=/cargo-target,sharing=locked \
    /workflow/scripts/ci/release/cw-release-windows-build.sh

# The export target: the executable, its SHA-256 line and the admission line
# cw_windows_package.py printed for it, nothing else.
FROM scratch AS cw-x86_64-pc-windows-gnu
COPY --from=cw-release-build-x86_64-pc-windows-gnu /out/ /
