#!/usr/bin/env bash
# Runnable Milestone 4 security-parity verification helper & checklist (#8109).
#
# Executes the full automated security-parity test suite for `cw-metal-worker`,
# Linux VMM confinement (`codewire-confinement::metal_vmm`), and Kubernetes
# DaemonSet/NetworkPolicy isolation manifest checks, then prints a structured
# M4 Go/No-Go checklist.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Running Milestone 4 security-parity test suite (codewire-metal-worker)"
cargo test --locked -p codewire-metal-worker --test m4_security_parity -- --nocapture

echo "==> [2/4] Running full codewire-metal-worker test suite"
cargo test --locked -p codewire-metal-worker

echo "==> [3/4] Running Linux per-VM UID/Landlock/seccomp confinement proof (codewire-confinement)"
cargo test --locked -p codewire-confinement metal_vmm -- --nocapture

echo "==> [4/4] Verifying Kubernetes metal-worker isolation manifests"
DAEMONSET="deployments/k8s/metal-worker/daemonset.yaml"
NETPOL="deployments/k8s/metal-worker/network-policy.yaml"

grep -q 'codewire.sh/runtime-pool: metal-v2' "$DAEMONSET"
grep -q 'automountServiceAccountToken: false' "$DAEMONSET"
grep -q 'allowPrivilegeEscalation: false' "$DAEMONSET"
grep -q 'readOnlyRootFilesystem: true' "$DAEMONSET"
grep -q 'type: RuntimeDefault' "$DAEMONSET"
grep -q 'operator: DoesNotExist' "$DAEMONSET"
grep -q 'value: "\$(POD_IP):9443"' "$DAEMONSET"
if grep -Ev '^[[:space:]]*#' "$DAEMONSET" | grep -Eq '0\.0\.0\.0:9443|127\.0\.0\.1:9443'; then
  echo "ERROR: cw-metal-worker must bind to POD_IP, never 0.0.0.0 or 127.0.0.1" >&2
  exit 1
fi
if grep -Ev '^[[:space:]]*#' "$DAEMONSET" | grep -q 'SYS_MODULE'; then
  echo "ERROR: CAP_SYS_MODULE must never be granted to cw-metal-worker" >&2
  exit 1
fi

grep -q 'kind: NetworkPolicy' "$NETPOL"
grep -q -- '- Ingress' "$NETPOL"
grep -q -- '- Egress' "$NETPOL"
grep -q 'port: 9443' "$NETPOL"

cat <<'EOF'

========================================================================
Milestone 4 Security-Parity Verification Checklist (#8109)
========================================================================
[PASS] 1. Cross-tenant R2 AEAD AAD + NVMe cache + peer snapshot isolation
[PASS] 2. Cryptographic Ed25519 epoch-fencing & split-brain RPC rejection
[PASS] 3. Per-VM unprivileged UID/GID + Landlock + seccomp confinement
[PASS] 4. Noisy-neighbor cgroup v2 CPU/RAM/PIDs & CH disk rate-limit bounds
[PASS] 5. Fail-closed bearer auth middleware & per-VM 0600 credential wipe
[PASS] 6. Dedicated tainted `metal-v2` DaemonSet & default-deny NetworkPolicy

Manual / Cluster Go/No-Go Gates (tracked on #8109):
[ ]    7. Live Dev/canary `codewire/pentest` red-team lateral-movement audit
[ ]    8. Prod canary worker pair telemetry comparison & owner Go/No-Go sign-off
========================================================================
EOF
