# The `standard` profile's runtime image (#5602): the one container of a
# standard sandbox Pod, which boots the sandbox's VM. Its context comes from
# scripts/ci/images/pod-runtime-context.py: a cw and the local VM runtime of
# the same source, each checked against its digest. Admission pins this
# image by digest, its entrypoint and its user; the Pod sets no command.
# Checksum-pinned Ubuntu Noble glibc (CVE-2026-136270) and shadow
# (CVE-2026-150246) security updates. Immutable snapshot.ubuntu.com URLs use
# the Ubuntu origin admitted by the trusted CI builder.
FROM scratch AS ubuntu-security-debs
ADD --checksum=sha256:e6fe66bfd5bbb40043020611458689937464965f928832128bb952deb6c4e37f \
    https://snapshot.ubuntu.com/ubuntu/20261210T000000Z/pool/main/g/glibc/libc6_2.39-0ubuntu8.13_amd64.deb /debs/libc6.deb
ADD --checksum=sha256:12b06e00f91375635149b5f6a20da4bb85da6f916a57128dbb429653764fb18b \
    https://snapshot.ubuntu.com/ubuntu/20261210T000000Z/pool/main/g/glibc/libc-bin_2.39-0ubuntu8.13_amd64.deb /debs/libc-bin.deb
ADD --checksum=sha256:6b746d6b5a1181d3b966edcaa7c7fa7cdeda5049153ba6f41cfeedae973616b0 \
    https://snapshot.ubuntu.com/ubuntu/20261218T000000Z/pool/main/s/shadow/login_4.13+dfsg1-4ubuntu3.4_amd64.deb /debs/login.deb
ADD --checksum=sha256:58a25490f051a4e0d40407d908d619c60c0dfecf23fa6bc1fb8af3c93227a892 \
    https://snapshot.ubuntu.com/ubuntu/20261218T000000Z/pool/main/s/shadow/passwd_4.13+dfsg1-4ubuntu3.4_amd64.deb /debs/passwd.deb

FROM ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

RUN --mount=type=bind,from=ubuntu-security-debs,source=/debs,target=/tmp/debs,readonly \
    DEBIAN_FRONTEND=noninteractive dpkg -i --force-confold \
      /tmp/debs/libc6.deb /tmp/debs/libc-bin.deb \
      /tmp/debs/login.deb /tmp/debs/passwd.deb

COPY --chown=0:0 cw /usr/local/bin/cw
# The runtime keeps the modes the context gives it (0700 directories, 0500
# executables, 0400 data) and belongs to the user the runtime runs as, as the
# local runtime's artifact admission requires.
COPY --chown=1000:1000 runtime /opt/codewire/runtime
# uid 1000 is the Pod's user, so the base image's own user of that id goes.
# /codewire/run carries the readiness file, /state the claim and /image the
# workspace disk.
RUN userdel --remove ubuntu && \
    chmod 0700 /opt/codewire/runtime && \
    mkdir -p /codewire/run /state /image && \
    chown 1000:1000 /codewire/run /state

USER 1000:1000
# Pre-bake the sealed read-only cw-runtime ext4 catalog once at image build
# time so cold standard Pod boots open it directly from page cache instead of
# copying runtime.pack and running mkfs.ext4 + debugfs on the sandbox PVC.
RUN /usr/local/bin/cw __pod-runtime-prepare-catalog

# Seal the entire /opt/codewire/runtime tree root-owned and non-writable
# (0555 directories and executables, 0444 data) so the Pod's uid 1000 user
# cannot chmod, replace, or mutate Cloud Hypervisor, vmlinux, or runtime.raw,
# then strip every interactive/POSIX shell binary (#6207: probes invoke
# `["/usr/local/bin/cw", "__pod-runtime-ready"]` directly without a shell).
USER 0:0
RUN chown -R 0:0 /opt/codewire/runtime && \
    find /opt/codewire/runtime -type d -exec chmod 0555 {} + && \
    find /opt/codewire/runtime -type f -perm /0100 -exec chmod 0555 {} + && \
    find /opt/codewire/runtime -type f ! -perm /0100 -exec chmod 0444 {} + && \
    rm -f /bin/sh /usr/bin/sh /bin/bash /usr/bin/bash /bin/dash /usr/bin/dash /bin/rbash /usr/bin/rbash

USER 1000:1000
ENTRYPOINT ["/usr/local/bin/cw", "__pod-runtime"]
