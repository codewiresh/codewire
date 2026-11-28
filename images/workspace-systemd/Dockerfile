# Compatibility wrapper while deployments transition from `workspace-systemd`
# to the unified `workspace` image, which now installs systemd, unit masks,
# lingering, and `codewire-daemon.service` directly (docs/dev/SYSTEMD-WORKSPACE.md,
# #5638). Keeps the root + `/sbin/init` OCI defaults for callers still referencing
# `codewire/workspace-systemd`.
ARG BASE_IMAGE_REF
FROM ${BASE_IMAGE_REF}
USER root
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT []
CMD ["/sbin/init"]
