# Local Kind development image for cw-metal-worker + cw-metal-holder +
# cw-metal-vmm-shim (`scripts/dev/kind/metal-v2-smoke.sh`). Packages locally
# compiled binaries into a minimal Ubuntu Noble runtime image (glibc 2.39) for
# fast iteration on a KVM-capable workstation. Never promotable; nothing here
# is published.
ARG BASE_IMAGE=ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
FROM ${BASE_IMAGE}

RUN mkdir -p /opt/codewire/runtime/artifacts /var/lib/cw-metal-worker /var/lib/cw-metal-holder /run/netns

COPY cw-metal-worker /cw-metal-worker
COPY cw-metal-vmm-shim /cw-metal-vmm-shim
COPY cw-metal-holder /cw-metal-holder
COPY cw-holder-init /cw-holder-init

USER 65532:65532
ENTRYPOINT ["/cw-metal-worker"]
