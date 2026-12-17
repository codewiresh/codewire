# The workspace support image: it ships only `cw`, the workspace daemon that
# every sandbox Pod runs (from an image volume or an init-container copy).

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

# The shared reviewed Rust build base. The static amd64 asset stage has no
# certificate store, so the image takes its public trust bundle from here.
FROM codewire-rust-base AS rust-builder

# The checked-in host wrapper binds this reserved context after admitting the
# complete static CW record and OCI archive. Without that binding it stays an
# empty local stage; BuildKit cannot turn the name into a registry pull.
FROM scratch AS codewire-verified-cw

FROM scratch AS cw-builder-amd64
COPY --from=codewire-verified-cw --chown=0:0 --chmod=0555 /cw /out/cw
COPY --from=codewire-verified-cw --chown=0:0 --chmod=0444 /provenance.json /out/provenance/provenance.json

# ARM retains its existing native build. It does not claim the verified amd64
# startup asset or the platform updater capability.
FROM codewire-rust-base AS cw-builder-arm64
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# Cargo needs every [patch] path the root manifest names (#3980).
COPY third_party/sqlx-sqlite-unused ./third_party/sqlx-sqlite-unused
COPY crates ./crates
COPY proto ./proto
COPY libs/daemon-proto ./libs/daemon-proto
ARG CODEWIRE_SCCACHE_MODE=disabled
ARG SCCACHE_BUCKET
ARG SCCACHE_ENDPOINT
ARG CODEWIRE_SCCACHE_PREFIX
ARG CODEWIRE_RUST_PROFILE=runtime
# Cargo's job count, set on the trusted BuildKit builder to fit its memory
# (scripts/ci/setup/trusted-buildkit.sh); empty means Cargo's default.
ARG CARGO_BUILD_JOBS
RUN --mount=type=cache,id=codewire-daemon-cw-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=codewire-daemon-cw-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=codewire-sccache-v2,target=/var/cache/sccache,sharing=shared \
    --mount=type=secret,id=aws_shared_credentials \
    find Cargo.toml Cargo.lock crates proto libs/daemon-proto -type f -exec touch {} + && \
    codewire-rust-build cargo build --locked --profile "$CODEWIRE_RUST_PROFILE" -p codewire-cli-bin --bin cw \
    && mkdir -p /out/provenance \
    && cp "target/$CODEWIRE_RUST_PROFILE/cw" /out/cw

FROM cw-builder-${TARGETARCH} AS cw-builder

FROM ${DEBIAN_IMAGE}
RUN --mount=type=bind,from=debian-security-debs,source=/debs,target=/tmp/debs,readonly \
    DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \
      /tmp/debs/libc6.deb /tmp/debs/libc-bin.deb \
      /tmp/debs/zlib1g.deb /tmp/debs/libzstd1.deb /tmp/debs/libpam0g.deb /tmp/debs/libpam-modules-bin.deb \
      /tmp/debs/libuuid1.deb /tmp/debs/libblkid1.deb /tmp/debs/libmount1.deb /tmp/debs/libsmartcols1.deb \
    && DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \
      /tmp/debs/libpam-modules.deb /tmp/debs/libpam-runtime.deb \
      /tmp/debs/bsdutils.deb /tmp/debs/mount.deb /tmp/debs/util-linux.deb /tmp/debs/util-linux-extra.deb \
      /tmp/debs/login.deb /tmp/debs/passwd.deb
LABEL org.opencontainers.image.source="https://github.com/codewiresh/codewire" \
      org.opencontainers.image.title="codewire-daemon"
COPY --from=rust-builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=cw-builder --chown=0:0 --chmod=0555 /out/cw /usr/local/bin/cw
COPY --from=cw-builder --chown=0:0 /out/provenance/ /usr/local/share/codewire/cw-runtime/
RUN /usr/local/bin/cw --version
ENTRYPOINT ["/usr/local/bin/cw"]
