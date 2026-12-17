# codewire Rust services — one image, many entrypoints.
#
# Builds every Rust server binary once (shared deps compiled a single time)
# and ships them together, the same model as the Go `server` image. Each
# deployment selects its binary via `command`:
#
#   deployments/k8s/idp            → command: ["/codewire-idp"]
#   deployments/k8s/orchestration  → command: ["/codewire-orchestration"]
#   deployments/k8s/billing        → command: ["/codewire-billing"]
#   deployments/k8s/cache          → command: ["/codewire-cache"]
#   deployments/k8s/coordinator    → command: ["/codewire-coordinator"]
#   schema bootstrap               → command: ["/codewire-db-migrate"]
#   runtime UDP peer relay         → command: ["/codewire-udp-relay"]
#   isolated credential authority  → command: ["/codewire-credential-service"]
#   /dev/kvm device plugin         → command: ["/cw-kvm-device-plugin"]
#   diagnostics                    → command: ["/sidecar-smoke"]
#
# Built+pushed as codewire/services by .gitea/workflows/ci.yaml. Build from
# the repo root:
#
#   docker buildx bake --file docker-bake.hcl --pull --load \
#     --set 'services.tags=codewire-services:dev' services
#
# protoc is a build dependency of codewire-orchestration's temporalio-sdk
# family (prost-wkt-types). It comes from one checksum-pinned upstream archive;
# the image never consults an operating-system package repository.

ARG DEBIAN_IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG TARGETARCH

# Checksum-pinned bookworm-security updates for the minimal Debian runtime
# (zlib1g CVE-2026-85091, pam CVE-2025-6020/CVE-2024-22365, libzstd1 CVE-2026-124851,
# glibc/libc-bin CVE-2026-136270, util-linux CVE-2026-53613/CVE-2026-53615,
# shadow/login/passwd CVE-2026-150246).
# Immutable snapshot.debian.org URLs use the Debian origin admitted by the trusted CI builder.
FROM scratch AS debian-security-debs-amd64
ADD --checksum=sha256:ad9f1ea0537a32c9eaecc619563a9db596a5dee33afce8393b1083f22d301e1d \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/z/zlib/zlib1g_1.2.13.dfsg-1%2Bdeb12u1_amd64.deb /debs/zlib1g.deb
ADD --checksum=sha256:2cc3411d70739d7f09ee8f1dd145903320294e36bf6bda3cb56dd25eb9a8505f \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam0g_1.5.2-6%2Bdeb12u3_amd64.deb /debs/libpam0g.deb
ADD --checksum=sha256:085074025fc11242d320d0aea861f614e075cf80a273024666b950ffe0411f51 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam-modules-bin_1.5.2-6%2Bdeb12u3_amd64.deb /debs/libpam-modules-bin.deb
ADD --checksum=sha256:70df6c0f65623896680c3b1199b980fdac9f2274bdfcb24685eca1100644db1d \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam-modules_1.5.2-6%2Bdeb12u3_amd64.deb /debs/libpam-modules.deb
ADD --checksum=sha256:7781327aaebee1fc215eeb280385385122a424b964169ca48763f26390aba509 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam-runtime_1.5.2-6%2Bdeb12u3_all.deb /debs/libpam-runtime.deb
ADD --checksum=sha256:67dc1ee693e5c22b1a2be2bb70d8244b040836ce3f5dd79e006f7806bc3d9f1c \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/libz/libzstd/libzstd1_1.5.4%2Bdfsg2-5%2Bdeb12u1_amd64.deb /debs/libzstd1.deb
ADD --checksum=sha256:292f3899f35d62b04d97a519d099ed474bcf8208b4c2a367a80ed577810c2064 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/g/glibc/libc6_2.36-9%2Bdeb12u15_amd64.deb /debs/libc6.deb
ADD --checksum=sha256:3459e7cff90df2252857d38839cd19260b770e92dacca5696a8be4833a726a5f \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/g/glibc/libc-bin_2.36-9%2Bdeb12u15_amd64.deb /debs/libc-bin.deb
ADD --checksum=sha256:2bb15378c26a9f49594838ce8cfa060716db686ad5c2f19948544885d4c1e4f0 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/bsdutils_2.38.1-5%2Bdeb12u4_amd64.deb /debs/bsdutils.deb
ADD --checksum=sha256:20d0e4391f05a7223e446cc119ef32d5c94c8de0428ce670f46596bf21f7cc32 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libblkid1_2.38.1-5%2Bdeb12u4_amd64.deb /debs/libblkid1.deb
ADD --checksum=sha256:95d66e64efcc91e3fb727d566e6e2c5d4eff03384bf9d18ccd64b21488e4d0cb \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libmount1_2.38.1-5%2Bdeb12u4_amd64.deb /debs/libmount1.deb
ADD --checksum=sha256:ddfca769625cfe74ff5f5ee7382caba0c9818e5a207b8cf36f6a242b537a806e \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libsmartcols1_2.38.1-5%2Bdeb12u4_amd64.deb /debs/libsmartcols1.deb
ADD --checksum=sha256:315500f13c5e74bffd953a7aa4ee5a524dfc3e01f385556953f68eac2f5d13eb \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libuuid1_2.38.1-5%2Bdeb12u4_amd64.deb /debs/libuuid1.deb
ADD --checksum=sha256:ffb73d361b2761e273051eac749c924740f5c8023d2fefa18382ebc3be05f823 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/mount_2.38.1-5%2Bdeb12u4_amd64.deb /debs/mount.deb
ADD --checksum=sha256:8ebae6da0fee123e5204defcf0726459b8b7780eebe51a2d9c0c7d7389674485 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/util-linux_2.38.1-5%2Bdeb12u4_amd64.deb /debs/util-linux.deb
ADD --checksum=sha256:21b3b3e3cab69fa0eb0a0d7ff77845b66e0fc3aa7a685c289ad003e8077b0178 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/util-linux-extra_2.38.1-5%2Bdeb12u4_amd64.deb /debs/util-linux-extra.deb
ADD --checksum=sha256:ac9301a38a247104e733d1237de1bf335f7a3c17d390dac7205552e6e5deca58 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/s/shadow/login_4.13.1%2Bdfsg1-0%2Bdeb12u1_amd64.deb /debs/login.deb
ADD --checksum=sha256:f20781e7c046a253514c16d0d3ef2acf7961151952cf3d1e3b44f6d05a6f27f9 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/s/shadow/passwd_4.13.1%2Bdfsg1-0%2Bdeb12u1_amd64.deb /debs/passwd.deb

FROM scratch AS debian-security-debs-arm64
ADD --checksum=sha256:61477d8059daf1765683a73099cc17941e1970acb520fd238646dedf99eb16f6 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/z/zlib/zlib1g_1.2.13.dfsg-1%2Bdeb12u1_arm64.deb /debs/zlib1g.deb
ADD --checksum=sha256:e473d380b9018bf483cc1f1414191f9b753e9c236e56fd18ddb2fe5b115f50e3 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam0g_1.5.2-6%2Bdeb12u3_arm64.deb /debs/libpam0g.deb
ADD --checksum=sha256:85ef9de09c26c9f920b1375912251810184ec5414fc4018c93eb19c31b7cdc1f \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam-modules-bin_1.5.2-6%2Bdeb12u3_arm64.deb /debs/libpam-modules-bin.deb
ADD --checksum=sha256:12363acbcdd24d487cd9fca7ae641920ed53562e57623dfbdade8aea2c6ed41f \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam-modules_1.5.2-6%2Bdeb12u3_arm64.deb /debs/libpam-modules.deb
ADD --checksum=sha256:7781327aaebee1fc215eeb280385385122a424b964169ca48763f26390aba509 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/p/pam/libpam-runtime_1.5.2-6%2Bdeb12u3_all.deb /debs/libpam-runtime.deb
ADD --checksum=sha256:2032e10b4dd01ec97d157aa1f6474efd6320bb70c6a7cae003e1b8eba3b566f8 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/libz/libzstd/libzstd1_1.5.4%2Bdfsg2-5%2Bdeb12u1_arm64.deb /debs/libzstd1.deb
ADD --checksum=sha256:dff0a62dbb82a2ddb37dfd8e5726e283aa69c8fae4863effb06256a3989d154d \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/g/glibc/libc6_2.36-9%2Bdeb12u15_arm64.deb /debs/libc6.deb
ADD --checksum=sha256:d3791b6e1a392ec4599093eaa97a6c6adcfefb2016d63bd620327bf3aab089f4 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/g/glibc/libc-bin_2.36-9%2Bdeb12u15_arm64.deb /debs/libc-bin.deb
ADD --checksum=sha256:67d6672f128990582d09bcc7d5b98edd5417c9f985d0e1162fa7f54f5274a734 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/bsdutils_2.38.1-5%2Bdeb12u4_arm64.deb /debs/bsdutils.deb
ADD --checksum=sha256:26ad8c9bd73676a6583f4a9cb5cb870e991f905d012d6776e4da6c0c3b51d585 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libblkid1_2.38.1-5%2Bdeb12u4_arm64.deb /debs/libblkid1.deb
ADD --checksum=sha256:ad34874487006bc49c987b821661b2712d7d67aa33e7b2f874db0ea724e56715 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libmount1_2.38.1-5%2Bdeb12u4_arm64.deb /debs/libmount1.deb
ADD --checksum=sha256:e3c39956acd6b8032d8f4ed53955fb42dbc80dec79bb6f1dde43111671aa5217 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libsmartcols1_2.38.1-5%2Bdeb12u4_arm64.deb /debs/libsmartcols1.deb
ADD --checksum=sha256:be48346131a237a030cc7c4c499a740322f0be728c1f2d2d250ffe6ae41be191 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/libuuid1_2.38.1-5%2Bdeb12u4_arm64.deb /debs/libuuid1.deb
ADD --checksum=sha256:ef4f55a8dee10a9c07bdcc59a99752da0f2c8fad78effb43b09c24144c52ea3d \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/mount_2.38.1-5%2Bdeb12u4_arm64.deb /debs/mount.deb
ADD --checksum=sha256:f174f7c5a80d9cc6974c66ddb3f4e8dddaa3c9000992ab025ac02dce0ade4611 \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/util-linux_2.38.1-5%2Bdeb12u4_arm64.deb /debs/util-linux.deb
ADD --checksum=sha256:5c515861fe1468424c20614bc1255749fa9e6af77a28fa967c62d8ce52205a4a \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/u/util-linux/util-linux-extra_2.38.1-5%2Bdeb12u4_arm64.deb /debs/util-linux-extra.deb
ADD --checksum=sha256:14f113b94fee007ba7994f1357d8522466afc299404e0441b2e4c224e07b370c \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/s/shadow/login_4.13.1%2Bdfsg1-0%2Bdeb12u1_arm64.deb /debs/login.deb
ADD --checksum=sha256:9dba660f90b37702d3727fdcefebd3ad1a607998bf2d17fe6c3cb59f260f094a \
    https://snapshot.debian.org/archive/debian-security/20261216T214700Z/pool/updates/main/s/shadow/passwd_4.13.1%2Bdfsg1-0%2Bdeb12u1_arm64.deb /debs/passwd.deb

FROM debian-security-debs-${TARGETARCH} AS debian-security-debs

# Only the two selected-agent tools and their missing crypto library are
# extracted. These official Bookworm artifacts are independently checksum
# pinned for both architectures; no package scripts or dependency resolver run.
# Immutable Debian snapshots use the dependency origin already admitted by CI.
# Debian tracks CVE-2026-73281 as postponed in this OpenSSH version. Its
# lock/session-bind path is not exposed by our identities/sign-only adapter;
# the private agent is never forwarded and is drained after each Sign.
FROM ${DEBIAN_IMAGE} AS ssh-tools-amd64
ADD --checksum=sha256:42c250b8b9110382488c53c066a960bc564ddac2cb9e449f47b6cdbb5fc1cb60 \
    https://snapshot.debian.org/archive/debian/20260505T204143Z/pool/main/o/openssh/openssh-client_9.2p1-2%2Bdeb12u10_amd64.deb /openssh.deb
ADD --checksum=sha256:89be24b41bff568ee6e7caf5680a3d808e80315ed92e407056ce0fa7a5bda025 \
    https://snapshot.debian.org/archive/debian/20260612T023739Z/pool/main/o/openssl/libssl3_3.0.20-1%7Edeb12u2_amd64.deb /libssl.deb
RUN dpkg-deb --extract /openssh.deb /payload && \
    dpkg-deb --extract /libssl.deb /payload && \
    install -D /payload/usr/bin/ssh-agent /out/usr/bin/ssh-agent && \
    install -D /payload/usr/bin/ssh-add /out/usr/bin/ssh-add && \
    install -Dm644 /payload/usr/lib/x86_64-linux-gnu/libcrypto.so.3 /out/usr/lib/x86_64-linux-gnu/libcrypto.so.3 && \
    install -Dm644 /payload/usr/share/doc/openssh-client/copyright /out/usr/share/doc/openssh-client/copyright && \
    install -Dm644 /payload/usr/share/doc/libssl3/copyright /out/usr/share/doc/libssl3/copyright

FROM ${DEBIAN_IMAGE} AS ssh-tools-arm64
ADD --checksum=sha256:72f7cb7eb432038a62cd89e0552b352a514e880fe3907e73dc50ca2ef6d088d7 \
    https://snapshot.debian.org/archive/debian/20260505T204143Z/pool/main/o/openssh/openssh-client_9.2p1-2%2Bdeb12u10_arm64.deb /openssh.deb
ADD --checksum=sha256:a256e03cc3abd7243ac5c6ee91a9deb56478221ef0d3c2b0748551e13140c0bf \
    https://snapshot.debian.org/archive/debian/20260612T023739Z/pool/main/o/openssl/libssl3_3.0.20-1%7Edeb12u2_arm64.deb /libssl.deb
RUN dpkg-deb --extract /openssh.deb /payload && \
    dpkg-deb --extract /libssl.deb /payload && \
    install -D /payload/usr/bin/ssh-agent /out/usr/bin/ssh-agent && \
    install -D /payload/usr/bin/ssh-add /out/usr/bin/ssh-add && \
    install -Dm644 /payload/usr/lib/aarch64-linux-gnu/libcrypto.so.3 /out/usr/lib/aarch64-linux-gnu/libcrypto.so.3 && \
    install -Dm644 /payload/usr/share/doc/openssh-client/copyright /out/usr/share/doc/openssh-client/copyright && \
    install -Dm644 /payload/usr/share/doc/libssl3/copyright /out/usr/share/doc/libssl3/copyright

FROM ssh-tools-${TARGETARCH} AS selected-ssh-tools

# This same minimal runtime stage can be qualified without recompiling the
# product. The final services image inherits these exact files and helper.
FROM ${DEBIAN_IMAGE} AS ssh-runtime
RUN --mount=type=bind,from=debian-security-debs,source=/debs,target=/tmp/debs,readonly \
    DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \
      /tmp/debs/libc6.deb /tmp/debs/libc-bin.deb \
      /tmp/debs/zlib1g.deb /tmp/debs/libzstd1.deb /tmp/debs/libpam0g.deb /tmp/debs/libpam-modules-bin.deb \
      /tmp/debs/libuuid1.deb /tmp/debs/libblkid1.deb /tmp/debs/libmount1.deb /tmp/debs/libsmartcols1.deb \
    && DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \
      /tmp/debs/libpam-modules.deb /tmp/debs/libpam-runtime.deb \
      /tmp/debs/bsdutils.deb /tmp/debs/mount.deb /tmp/debs/util-linux.deb /tmp/debs/util-linux-extra.deb \
      /tmp/debs/login.deb /tmp/debs/passwd.deb
COPY --from=selected-ssh-tools /out/ /
COPY --chmod=755 crates/codewire-credential-broker/src/ssh_agent/askpass.sh /usr/local/libexec/codewire/ssh-askpass
USER 65532:65532

FROM codewire-rust-base AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# Cargo needs every [patch] path the root manifest names (#3980).
COPY third_party/sqlx-sqlite-unused ./third_party/sqlx-sqlite-unused
COPY crates ./crates
# codewire-proto (a codewire-server-core dependency since connect-rpc 03
# WI-2) compiles proto/codewire/** + proto/google/rpc/** at build time in its
# build script — the contract sources must be in the build context.
COPY proto ./proto
# WI-R4 makes orchestration's authenticated environment proxy consume the
# private daemon protocol through codewire-daemon-proto. Its build script
# compiles this separate internal schema at build time.
COPY libs/daemon-proto ./libs/daemon-proto
ARG CODEWIRE_SCCACHE_MODE=disabled
ARG SCCACHE_BUCKET
ARG SCCACHE_ENDPOINT
ARG CODEWIRE_SCCACHE_PREFIX
ARG CODEWIRE_RUST_PROFILE=runtime
# Cargo's job count, set on the trusted BuildKit builder to fit its memory
# (scripts/ci/setup/trusted-buildkit.sh); empty means Cargo's default.
ARG CARGO_BUILD_JOBS
ARG CODEWIRE_ORCHESTRATION_FEATURES=
# One Cargo invocation builds every shipped binary: the three historical
# invocations shared one target tree and lockfile, so their common dependency
# graph (including codewire-server-core, which differed only by the additive
# kubernetes-identity feature) compiled up to three times. Feature flags here
# enable only optional dependencies, so Cargo's additive unification keeps
# each binary's behavior identical while every dependency compiles once.
RUN --mount=type=cache,id=codewire-services-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=codewire-services-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=codewire-sccache-v2,target=/var/cache/sccache,sharing=shared \
    --mount=type=secret,id=aws_shared_credentials \
    find Cargo.toml Cargo.lock crates proto libs/daemon-proto -type f -exec touch {} + && \
    feature_args='codewire-credential-service/enrollment' && \
    case "$CODEWIRE_ORCHESTRATION_FEATURES" in \
      '') ;; \
      kind-e2e) \
        feature_args="$feature_args codewire-orchestration/kind-e2e codewire-credential-service/kind-e2e codewire-coordinator/kind-e2e" ;; \
      *) \
        feature_args="$feature_args codewire-orchestration/$CODEWIRE_ORCHESTRATION_FEATURES" ;; \
    esac && \
    codewire-rust-build cargo build --locked --profile "$CODEWIRE_RUST_PROFILE" \
      -p codewire-idp --bin codewire-idp \
      -p codewire-orchestration --bin codewire-orchestration --bin sidecar-smoke \
      -p codewire-billing --bin codewire-billing --bin billing-runtime-smoke \
      -p codewire-cache --bin codewire-cache \
      -p codewire-coordinator --bin codewire-coordinator \
      -p codewire-server-core --bin codewire-db-migrate \
      -p codewire-udp-relay --bin codewire-udp-relay \
      -p codewire-credential-service --bin codewire-credential-service \
      -p codewire-kvm-device-plugin --bin cw-kvm-device-plugin \
      --features "$feature_args" && \
    mkdir -p /out && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-idp" /out/codewire-idp && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-orchestration" /out/codewire-orchestration && \
    cp "target/$CODEWIRE_RUST_PROFILE/sidecar-smoke" /out/sidecar-smoke && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-billing" /out/codewire-billing && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-cache" /out/codewire-cache && \
    cp "target/$CODEWIRE_RUST_PROFILE/billing-runtime-smoke" /out/codewire-billing-runtime-smoke && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-coordinator" /out/codewire-coordinator && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-db-migrate" /out/codewire-db-migrate && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-udp-relay" /out/codewire-udp-relay && \
    cp "target/$CODEWIRE_RUST_PROFILE/codewire-credential-service" /out/codewire-credential-service && \
    cp "target/$CODEWIRE_RUST_PROFILE/cw-kvm-device-plugin" /out/cw-kvm-device-plugin && \
    mkdir -p /out/kind-fixtures /out/kind-git-runtime /out/kind-derp && \
    if [ "$CODEWIRE_ORCHESTRATION_FEATURES" = kind-e2e ]; then \
      codewire-rust-build cargo build --locked --profile "$CODEWIRE_RUST_PROFILE" \
        -p codewire-derp --bin codewire-derp && \
      cp "target/$CODEWIRE_RUST_PROFILE/codewire-derp" /out/kind-derp/codewire-derp && \
      codewire-rust-build cargo test --locked --profile "$CODEWIRE_RUST_PROFILE" \
        -p codewire-credential-service --features enrollment,kind-e2e --lib --no-run \
        --message-format=json > /tmp/credential-fixture-artifacts.jsonl && \
      credential_fixture="$(sed -n '/"reason":"compiler-artifact"/{/"test":true/{s@.*"executable":"\(/src/target/'"$CODEWIRE_RUST_PROFILE"'/build/codewire-credential-service/[0-9a-f][0-9a-f]*/out/codewire_credential_service-[0-9a-f][0-9a-f]*\)".*@\1@p;}}' /tmp/credential-fixture-artifacts.jsonl)" && \
      test -n "$credential_fixture" && test -x "$credential_fixture" && \
      "$credential_fixture" --list > /tmp/credential-fixture-tests.txt && \
      grep -qx 'runtime::kind::serve_kind_credential_fixture: test' /tmp/credential-fixture-tests.txt && \
      cp "$credential_fixture" /out/kind-fixtures/credential-service && \
      test "$(git --version)" = 'git version 2.39.5' && \
      install -D /usr/bin/git /out/kind-git-runtime/usr/bin/git && \
      install -D /usr/lib/git-core/git-http-backend /out/kind-git-runtime/usr/lib/git-core/git-http-backend && \
      ln -s ../../bin/git /out/kind-git-runtime/usr/lib/git-core/git && \
      ln -s git /out/kind-git-runtime/usr/lib/git-core/git-upload-pack && \
      ln -s git /out/kind-git-runtime/usr/lib/git-core/git-pack-objects && \
      install -Dm644 /usr/share/doc/git/copyright /out/kind-git-runtime/usr/share/doc/git/copyright; \
    fi

FROM ssh-runtime
COPY --from=builder /out/codewire-idp /codewire-idp
COPY --from=builder /out/codewire-orchestration /codewire-orchestration
COPY --from=builder /out/sidecar-smoke /sidecar-smoke
COPY --from=builder /out/codewire-billing /codewire-billing
COPY --from=builder /out/codewire-cache /codewire-cache
COPY --from=builder /out/codewire-billing-runtime-smoke /codewire-billing-runtime-smoke
COPY --from=builder /out/codewire-coordinator /codewire-coordinator
COPY --from=builder /out/codewire-db-migrate /codewire-db-migrate
COPY --from=builder /out/codewire-udp-relay /codewire-udp-relay
COPY --from=builder /out/codewire-credential-service /codewire-credential-service
COPY --from=builder /out/cw-kvm-device-plugin /cw-kvm-device-plugin
# Empty in the promotable graph: cfg(test) code is built only by services-ci's
# kind-e2e feature, in the same runtime profile. No production fixture switch
# exists.
COPY --from=builder /out/kind-fixtures/ /codewire-kind-fixtures/
# Stock Git from the already digest-pinned Rust/Bookworm toolchain, only for
# the synthetic smart-HTTP provider. No client HTTP/SSH helpers, package resolver
# or new download. The pinned Debian runtime already supplies libpcre2/libz and
# libc/loader; do not overwrite them with the builder's older libc. Like the
# libtest payload above, this directory is empty outside kind-e2e + profile ci.
COPY --from=builder /out/kind-git-runtime/ /
# Kind's own DERP relay (tests/e2e/kind/tailnet.yaml, #3836). Like the payloads
# above, built only by services-ci's kind-e2e feature and empty otherwise; its
# own build, so it changes no shipped binary's feature set. Dev and Production
# run the codewire-derp image.
COPY --from=builder /out/kind-derp/ /
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
# Exercise the minimal Git closure in the actual non-root runtime, including
# CGI advertisement/pack transfer and child cleanup. Release proves absence.
RUN if [ -x /codewire-kind-fixtures/credential-service ]; then \
      /codewire-kind-fixtures/credential-service --list > /tmp/kind-git-tests.txt && \
      grep -qx 'runtime::kind::git::tests::stock_git_smart_http_round_trip: test' /tmp/kind-git-tests.txt && \
      /codewire-kind-fixtures/credential-service --exact \
        runtime::kind::git::tests::stock_git_smart_http_round_trip --test-threads=1 && \
      rm /tmp/kind-git-tests.txt && \
      test -x /codewire-derp; \
    else \
      test ! -e /usr/bin/git && test ! -e /usr/lib/git-core/git-http-backend && \
      test ! -e /usr/lib/git-core/git-upload-pack && test ! -e /usr/lib/git-core/git-pack-objects && \
      test ! -e /codewire-derp; \
    fi
# No ENTRYPOINT: each deployment sets `command` to pick its binary.
