#!/usr/bin/env bash
# One-command local Kind KVM smoke for Metal V2 2-Pod architecture
# (`cw-metal-vmm-holder` + `cw-metal-worker` + orchestration RBAC &
# NetworkPolicy parity).
#
# Runs against an isolated scratch Kind cluster with /dev/kvm, /dev/net/tun,
# and /dev/vhost-vsock mounted into the node so workers can verify real hosted
# Cloud Hypervisor KVM lifecycle (warm standby claim, guest exec + boot_id,
# persistent volume attach/detach/reattach, snapshot/fork, checkpoint/restore,
# and live cw-metal-worker Pod restart adoption) locally before pushing to CI.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
KIND_CLUSTER_NAME="${KIND_CLUSTER_NAME:-cw-metal-v2-smoke}"
KIND_NODE_IMAGE="${KIND_NODE_IMAGE:-kindest/node:v1.34.0}"
KEEP_CLUSTER="${KEEP_CLUSTER:-0}"
SKIP_BUILD="${SKIP_BUILD:-0}"
CHECK_LIVE_ADOPTION="${CHECK_LIVE_ADOPTION:-1}"
POD_RUNTIME_IMAGE="${POD_RUNTIME_IMAGE:-}"
WORKSPACE_DISK_DIR="${WORKSPACE_DISK_DIR:-}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/cw-kind-metal-v2/target}"
WORKSPACE_DISK_CACHE_DIR="${WORKSPACE_DISK_CACHE_DIR:-$HOME/.cache/cw-kind-metal-v2/workspace-disk}"
METAL_WORKER_IMAGE="codewire-metal-worker:local"
LOCAL_POD_RUNTIME_TAG="codewire-pod-runtime:local"
AUTH_TOKEN="local-kind-metal-v2-synthetic-token"
ORG_ID="00000000-0000-0000-0000-000000000002"
OVERLAY_DIR="$ROOT/deployments/k8s/overlays/local-kind-metal-v2"
CLUSTER_CONFIG="$ROOT/deployments/kind/cluster-config-metal-v2.yaml"
DOCKERFILE="$ROOT/deployments/docker/kind-metal-worker.Dockerfile"

usage() {
  cat <<'USAGE'
Usage:
  scripts/dev/kind/metal-v2-smoke.sh [options]

Options:
  --cluster NAME              Isolated Kind cluster name (default: cw-metal-v2-smoke)
  --keep-cluster              Keep the Kind cluster after the smoke exits
  --skip-build                Reuse existing codewire-metal-worker:local Docker image
  --check-live-adoption       Keep standby-claimed VM running across cw-metal-worker restart (default)
  --skip-live-adoption        Destroy VM before testing cw-metal-worker restart reconnection
  --pod-runtime-image REF     Pod-runtime image supplying Cloud Hypervisor, kernel, and cw
  --workspace-disk-dir DIR    Pre-built workspace disk directory (image.raw, record.json, config.json)
  --node-image REF            Kind node image (default: kindest/node:v1.34.0)
  -h, --help                  Show this help
USAGE
}

log() { printf '[kind-metal-v2] %s\n' "$*" >&2; }
die() { printf '[kind-metal-v2] ERROR: %s\n' "$*" >&2; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

kind_cluster_listed() {
  local clusters
  clusters="$(kind get clusters 2>/dev/null || true)"
  grep -Fxq "$1" <<<"$clusters"
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --cluster)
      [[ "$#" -ge 2 ]] || die "--cluster requires a value"
      KIND_CLUSTER_NAME="$2"
      shift 2
      ;;
    --keep-cluster)
      KEEP_CLUSTER=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --check-live-adoption)
      CHECK_LIVE_ADOPTION=1
      shift
      ;;
    --skip-live-adoption)
      CHECK_LIVE_ADOPTION=0
      shift
      ;;
    --pod-runtime-image)
      [[ "$#" -ge 2 ]] || die "--pod-runtime-image requires a value"
      POD_RUNTIME_IMAGE="$2"
      shift 2
      ;;
    --workspace-disk-dir)
      [[ "$#" -ge 2 ]] || die "--workspace-disk-dir requires a value"
      WORKSPACE_DISK_DIR="$2"
      shift 2
      ;;
    --node-image)
      [[ "$#" -ge 2 ]] || die "--node-image requires a value"
      KIND_NODE_IMAGE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[[ "$KIND_CLUSTER_NAME" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] \
  || die "invalid cluster name '$KIND_CLUSTER_NAME'"
[[ "$KIND_CLUSTER_NAME" != "codewire" && "$KIND_CLUSTER_NAME" != "codewire-e2e-ci" ]] \
  || die "refusing to use shared cluster name '$KIND_CLUSTER_NAME'; pass an isolated --cluster name"

require_cmd kind
require_cmd docker
require_cmd kubectl
require_cmd kustomize
require_cmd jq
require_cmd python3

[[ -c /dev/kvm ]] || die "/dev/kvm is required on the host"
[[ -c /dev/net/tun ]] || die "/dev/net/tun is required on the host"
[[ -c /dev/vhost-vsock ]] || die "/dev/vhost-vsock is required on the host"

CONTEXT="kind-${KIND_CLUSTER_NAME}"
NODE_CONTAINER="${KIND_CLUSTER_NAME}-control-plane"
BUILD_CTX=""
CW_HOST_BIN=""
CREATED_CLUSTER=0

cleanup() {
  local rc=$?
  trap '' INT TERM HUP
  if [[ "$rc" != "0" ]] && kind_cluster_listed "$KIND_CLUSTER_NAME"; then
    log "smoke failed (rc=${rc}); dumping Pod status and recent logs"
    kube get pods -o wide >&2 || true
    kube logs -l app.kubernetes.io/name=cw-metal-vmm-holder --all-containers=true --tail=60 >&2 || true
    kube logs -l app.kubernetes.io/name=cw-metal-worker --all-containers=true --tail=80 >&2 || true
  fi
  if [[ -n "$BUILD_CTX" && -d "$BUILD_CTX" ]]; then
    rm -rf "$BUILD_CTX" || true
  fi
  if [[ "$KEEP_CLUSTER" != "1" && "$CREATED_CLUSTER" == "1" ]]; then
    log "deleting scratch Kind cluster ${KIND_CLUSTER_NAME}"
    kind delete cluster --name "$KIND_CLUSTER_NAME" >/dev/null 2>&1 || true
  elif [[ "$KEEP_CLUSTER" == "1" ]]; then
    log "keeping Kind cluster ${KIND_CLUSTER_NAME} (context ${CONTEXT}); delete with: kind delete cluster --name ${KIND_CLUSTER_NAME}"
  fi
  exit "$rc"
}

trap cleanup EXIT
trap 'exit 130' INT TERM HUP

kube() {
  kubectl --context "$CONTEXT" --request-timeout=30s -n default "$@"
}

# cw-metal-worker binds strictly to $(POD_IP):9443 (never 127.0.0.1:9443), so
# invoke curl from the Kind node container directly to the Pod IP.
worker_curl() {
  local worker_ip="$1" path="$2"
  shift 2
  docker exec "$NODE_CONTAINER" curl -sfS --max-time 60 \
    -H "Authorization: Bearer ${AUTH_TOKEN}" \
    "$@" \
    "http://${worker_ip}:9443${path}"
}

wait_worker_readyz() {
  local worker_ip="$1"
  for _ in $(seq 1 240); do
    if docker exec "$NODE_CONTAINER" curl -sf --max-time 2 "http://${worker_ip}:9443/v1/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  die "cw-metal-worker at ${worker_ip}:9443 did not answer /v1/readyz within 120s"
}

# Execute a command inside a guest VM via cw-metal-worker's /v1/vms/{id}/connect/exec
# tunnel and the staged `cw __hosted-exec` gRPC ExecSession client inside the
# Kind node container (reaching $(POD_IP):9443 directly without touching host :7777).
vm_exec() {
  local worker_ip="$1" vm_id="$2" daemon_token="$3"
  shift 3

  docker exec -i "$NODE_CONTAINER" python3 - "$worker_ip" "$AUTH_TOKEN" "$vm_id" "$daemon_token" /usr/local/bin/cw "$@" <<'PY'
import os
import socket
import subprocess
import sys
import threading

worker_ip = sys.argv[1]
auth_token = sys.argv[2]
vm_id = sys.argv[3]
daemon_token = sys.argv[4]
cw_bin = sys.argv[5]
cmd = sys.argv[6:]

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 7777))
srv.listen(4)
srv.settimeout(30.0)

stop_event = threading.Event()
bridge_error = []

def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle_client(client_sock):
    upstream = None
    try:
        upstream = socket.create_connection((worker_ip, 9443), timeout=15.0)
        req = (
            f"GET /v1/vms/{vm_id}/connect/exec HTTP/1.1\r\n"
            f"Host: {worker_ip}:9443\r\n"
            f"Authorization: Bearer {auth_token}\r\n"
            f"Connection: upgrade\r\n"
            f"Upgrade: cw-metal-tunnel\r\n"
            f"\r\n"
        ).encode("ascii")
        upstream.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = upstream.recv(4096)
            if not chunk:
                raise RuntimeError("EOF before 101 upgrade response")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        status_line = head.split(b"\r\n", 1)[0].decode("latin1")
        if " 101 " not in status_line:
            raise RuntimeError(f"tunnel upgrade failed: {status_line}")
        upstream.settimeout(None)
        if rest:
            client_sock.sendall(rest)
        t1 = threading.Thread(target=pipe, args=(client_sock, upstream), daemon=True)
        t2 = threading.Thread(target=pipe, args=(upstream, client_sock), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except Exception as exc:
        bridge_error.append(str(exc))
    finally:
        client_sock.close()
        if upstream is not None:
            upstream.close()

def accept_loop():
    while not stop_event.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle_client, args=(c,), daemon=True).start()

acceptor = threading.Thread(target=accept_loop, daemon=True)
acceptor.start()

env = os.environ.copy()
env["CODEWIRE_DAEMON_AUTH_TOKEN"] = daemon_token
try:
    proc = subprocess.run([cw_bin, "__hosted-exec", "--", *cmd], env=env, timeout=30)
finally:
    stop_event.set()
    srv.close()

if proc.returncode != 0:
    if bridge_error:
        sys.stderr.write(f"[vm_exec bridge] {'; '.join(bridge_error)}\n")
    sys.exit(proc.returncode)
PY
}

vm_exec_wait() {
  local worker_ip="$1" vm_id="$2" daemon_token="$3"
  shift 3
  local out=""
  for _ in $(seq 1 40); do
    if out="$(vm_exec "$worker_ip" "$vm_id" "$daemon_token" "$@" 2>/dev/null)"; then
      printf '%s\n' "$out"
      return 0
    fi
    sleep 0.5
  done
  vm_exec "$worker_ip" "$vm_id" "$daemon_token" "$@"
}

find_ch_pids_in_holder() {
  local holder_pod="$1"
  # Linux truncates /proc/<pid>/comm to 15 bytes ("cloud-hyperviso"); match
  # that prefix and verify the full binary name in /proc/<pid>/cmdline.
  # shellcheck disable=SC2016
  kube exec "$holder_pod" -- sh -eu -c '
    for f in /proc/[0-9]*/comm; do
      [ -r "$f" ] || continue
      case "$(cat "$f" 2>/dev/null || true)" in
        cloud-hyperviso*)
          p="${f#/proc/}"
          p="${p%/comm}"
          if tr "\0" " " < "/proc/$p/cmdline" 2>/dev/null | grep -q "cloud-hypervisor"; then
            printf "%s\n" "$p"
          fi
          ;;
      esac
    done
  '
}

find_vm_ch_pid_in_holder() {
  local holder_pod="$1" vm_id="$2"
  # shellcheck disable=SC2016
  kube exec "$holder_pod" -- sh -eu -c '
    vm_id="$1"
    for f in /proc/[0-9]*/comm; do
      [ -r "$f" ] || continue
      case "$(cat "$f" 2>/dev/null || true)" in
        cloud-hyperviso*)
          p="${f#/proc/}"
          p="${p%/comm}"
          if tr "\0" " " < "/proc/$p/cmdline" 2>/dev/null | grep -q "$vm_id"; then
            printf "%s\n" "$p"
            exit 0
          fi
          ;;
      esac
    done
  ' -- "$vm_id"
}

resolve_pod_runtime_image() {
  if [[ -n "$POD_RUNTIME_IMAGE" ]]; then
    if ! docker image inspect "$POD_RUNTIME_IMAGE" >/dev/null 2>&1; then
      log "pulling pod-runtime image ${POD_RUNTIME_IMAGE}"
      docker pull "$POD_RUNTIME_IMAGE" >/dev/null
    fi
    docker tag "$POD_RUNTIME_IMAGE" "$LOCAL_POD_RUNTIME_TAG"
    return 0
  fi

  if docker image inspect "$LOCAL_POD_RUNTIME_TAG" >/dev/null 2>&1; then
    log "reusing cached ${LOCAL_POD_RUNTIME_TAG}"
    return 0
  fi

  local digest cached_id
  digest="$(tr -d '[:space:]' < "$ROOT/deployments/k8s/orchestration/pod-runtime-image.digest")"
  cached_id="$(docker images --digests --format '{{.Repository}}@{{.Digest}} {{.ID}}' \
    | awk -v d="$digest" '$1 ~ ("/pod-runtime@" d "$") { print $2; exit }')"
  if [[ -n "$cached_id" ]]; then
    log "tagging cached pod-runtime ${cached_id} as ${LOCAL_POD_RUNTIME_TAG}"
    docker tag "$cached_id" "$LOCAL_POD_RUNTIME_TAG"
    return 0
  fi

  if [[ -n "${CODEWIRE_IMAGE_REGISTRY:-}" ]]; then
    local ref="${CODEWIRE_IMAGE_REGISTRY}/codewire/pod-runtime@${digest}"
    log "pulling ${ref}"
    docker pull "$ref" >/dev/null
    docker tag "$ref" "$LOCAL_POD_RUNTIME_TAG"
    return 0
  fi

  die "pod-runtime image not found locally; pass --pod-runtime-image REF or set CODEWIRE_IMAGE_REGISTRY"
}

ensure_workspace_disk_dir() {
  if [[ -n "$WORKSPACE_DISK_DIR" ]]; then
    [[ -f "$WORKSPACE_DISK_DIR/image.raw" && -f "$WORKSPACE_DISK_DIR/record.json" && -f "$WORKSPACE_DISK_DIR/config.json" ]] \
      || die "--workspace-disk-dir must contain image.raw, record.json, and config.json"
    return 0
  fi

  WORKSPACE_DISK_DIR="$WORKSPACE_DISK_CACHE_DIR"
  if [[ -f "$WORKSPACE_DISK_DIR/image.raw" && -f "$WORKSPACE_DISK_DIR/record.json" && -f "$WORKSPACE_DISK_DIR/config.json" ]]; then
    log "reusing cached local workspace disk at ${WORKSPACE_DISK_DIR}"
    return 0
  fi

  local base_image=""
  for candidate in \
    "ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391" \
    "debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc" \
    "ubuntu:noble"; do
    if docker image inspect "$candidate" >/dev/null 2>&1; then
      base_image="$candidate"
      break
    fi
  done
  if [[ -z "$base_image" ]]; then
    base_image="ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
    log "pulling minimal rootfs base ${base_image}"
    docker pull "$base_image" >/dev/null
  fi

  log "building minimal systemd local workspace disk from ${base_image}"
  local work_dir cid arch arch_byte manifest_sha build_id rootfs_tag
  work_dir="$(mktemp -d "${TMPDIR:-/tmp}/cw-kind-wsdisk.XXXXXX")"
  mkdir -p "$work_dir/docker-ctx" "$work_dir/out" "$WORKSPACE_DISK_DIR"
  cp "$ROOT/images/workspace/systemd/stop-timeout.conf" "$work_dir/docker-ctx/"
  cp "$ROOT/images/workspace/systemd/codewire-daemon-run" "$work_dir/docker-ctx/"
  cp "$ROOT/images/workspace/systemd/codewire-daemon.service" "$work_dir/docker-ctx/"
  cat >"$work_dir/docker-ctx/Dockerfile" <<EOF
FROM ${base_image}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
      systemd systemd-sysv dbus dbus-user-session libpam-systemd ca-certificates e2fsprogs \\
    && rm -rf /var/lib/apt/lists/* \\
    && (userdel -r ubuntu 2>/dev/null || true) \\
    && (groupdel ubuntu 2>/dev/null || true) \\
    && groupadd -g 1000 codewire \\
    && useradd -u 1000 -g 1000 -m -s /bin/bash codewire \\
    && systemctl mask \\
      console-getty.service getty.target systemd-firstboot.service systemd-initctl.socket \\
      systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service \\
    && : > /etc/machine-id \\
    && systemctl set-default multi-user.target \\
    && ldconfig && touch /etc/.updated /var/.updated \\
    && install -d -m 0755 /var/lib/systemd/linger /etc/systemd/system.conf.d /etc/systemd/user.conf.d /usr/local/libexec/codewire \\
    && : > /var/lib/systemd/linger/codewire
COPY --chown=0:0 --chmod=0644 stop-timeout.conf /etc/systemd/system.conf.d/10-codewire-stop-timeout.conf
COPY --chown=0:0 --chmod=0644 stop-timeout.conf /etc/systemd/user.conf.d/10-codewire-stop-timeout.conf
COPY --chown=0:0 --chmod=0755 codewire-daemon-run /usr/local/libexec/codewire/codewire-daemon-run
COPY --chown=0:0 --chmod=0644 codewire-daemon.service /etc/systemd/system/codewire-daemon.service
RUN systemctl enable codewire-daemon.service
ENV container=oci
USER codewire
WORKDIR /home/codewire
EOF
  case "$(uname -m)" in
    x86_64) arch="amd64"; arch_byte=1 ;;
    aarch64|arm64) arch="arm64"; arch_byte=2 ;;
    *) rm -rf "$work_dir"; die "unsupported host arch $(uname -m)" ;;
  esac

  rootfs_tag="codewire-kind-wsrootfs:local"
  docker build -q -t "$rootfs_tag" "$work_dir/docker-ctx" >/dev/null
  manifest_sha="$(docker image inspect --format '{{.Id}}' "$rootfs_tag" | sed 's/^sha256://')"
  build_id="${manifest_sha:0:32}"
  local image_disk_id
  image_disk_id="$(python3 - "$arch_byte" "$manifest_sha" <<'PY'
import hashlib, struct, sys
h = hashlib.sha256()
h.update(b"codewire-local-image-disk-v1\x00")
h.update(struct.pack("<I", 1))
h.update(bytes([int(sys.argv[1])]))
h.update(bytes.fromhex(sys.argv[2]))
print(h.hexdigest())
PY
  )"

  cid="$(docker create "$rootfs_tag" /bin/true)"
  # Unpack rootfs and build ext4 as root inside a container so UID 0 (system
  # files) and UID 1000 (codewire) ownership are preserved in image.raw, along
  # with the guest-verified `rootfs.complete` marker.
  docker export "$cid" | docker run --rm -i -u 0:0 \
    -v "$work_dir/out:/out" \
    -e "HOST_UID=$(id -u)" \
    -e "HOST_GID=$(id -g)" \
    -e "IMAGE_DISK_ID=${image_disk_id}" \
    -e "BUILD_ID=${build_id}" \
    "$rootfs_tag" \
    /bin/sh -eu -c '
      mkdir -p /tmp/fs/lower
      tar -C /tmp/fs/lower -xf -
      printf "codewire-oci-lower-v1 %s build %s\n" "$IMAGE_DISK_ID" "$BUILD_ID" > /tmp/fs/rootfs.complete
      chmod 0444 /tmp/fs/rootfs.complete
      mkfs.ext4 -q -F -b 4096 -d /tmp/fs /out/image.raw 384M
      fsck_rc=0
      e2fsck -fy /out/image.raw >/dev/null 2>&1 || fsck_rc=$?
      [ "$fsck_rc" -le 1 ]
      resize2fs -M /out/image.raw >/dev/null 2>&1
      blocks="$(dumpe2fs -h /out/image.raw 2>/dev/null | awk -F: "/^Block count/ {gsub(/ /, \"\", \$2); print \$2}")"
      block_size="$(dumpe2fs -h /out/image.raw 2>/dev/null | awk -F: "/^Block size/ {gsub(/ /, \"\", \$2); print \$2}")"
      [ "$block_size" = "4096" ]
      truncate -s "$((blocks * block_size))" /out/image.raw
      chown "${HOST_UID}:${HOST_GID}" /out/image.raw
      chmod 0644 /out/image.raw
    '
  docker rm "$cid" >/dev/null
  mv -f "$work_dir/out/image.raw" "$work_dir/image.raw"
  local bytes
  bytes="$(stat -c %s "$work_dir/image.raw")"

  python3 - "$work_dir" "$arch" "$image_disk_id" "$manifest_sha" "$build_id" "$bytes" <<'PY'
import json, os, sys
work_dir, arch, image_disk_id, manifest_sha, build_id, disk_bytes = (
    sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
)

record = {
    "schema_version": 1,
    "image_disk_id": image_disk_id,
    "build_id": build_id,
    "format_version": 1,
    "architecture": arch,
    "manifest_sha256": manifest_sha,
    "disk_bytes": disk_bytes,
}
with open(os.path.join(work_dir, "record.json"), "w", encoding="utf-8") as f:
    json.dump(record, f, indent=2)
    f.write("\n")

config = {
    "architecture": arch,
    "os": "linux",
    "config": {
        "User": "codewire",
        "Env": [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "container=oci",
        ],
        "Cmd": ["/bin/sleep", "infinity"],
        "WorkingDir": "/home/codewire",
    },
    "rootfs": {
        "type": "layers",
        "diff_ids": [f"sha256:{manifest_sha}"],
    },
}
with open(os.path.join(work_dir, "config.json"), "w", encoding="utf-8") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
PY

  mv -f "$work_dir/image.raw" "$WORKSPACE_DISK_DIR/image.raw"
  mv -f "$work_dir/record.json" "$WORKSPACE_DISK_DIR/record.json"
  mv -f "$work_dir/config.json" "$WORKSPACE_DISK_DIR/config.json"
  chmod 0444 "$WORKSPACE_DISK_DIR/image.raw" "$WORKSPACE_DISK_DIR/record.json" "$WORKSPACE_DISK_DIR/config.json"
  rm -rf "$work_dir"
  log "built local workspace disk (${bytes} bytes) at ${WORKSPACE_DISK_DIR}"
}

build_metal_worker_image() {
  BUILD_CTX="$(mktemp -d "${TMPDIR:-/tmp}/cw-kind-metal-worker-ctx.XXXXXX")"

  # Extract the host `cw` binary from pod-runtime so `vm_exec` can invoke
  # `cw __hosted-exec` against guest VMs over `/v1/vms/{id}/connect/exec`.
  local cid
  cid="$(docker create "$LOCAL_POD_RUNTIME_TAG" /bin/true)"
  docker cp "${cid}:/usr/local/bin/cw" "$BUILD_CTX/cw"
  docker rm "$cid" >/dev/null
  chmod 0755 "$BUILD_CTX/cw"
  CW_HOST_BIN="$BUILD_CTX/cw"

  if [[ "$SKIP_BUILD" == "1" ]]; then
    docker image inspect "$METAL_WORKER_IMAGE" >/dev/null 2>&1 \
      || die "--skip-build set but ${METAL_WORKER_IMAGE} is not present in Docker"
    log "reusing existing ${METAL_WORKER_IMAGE} (--skip-build)"
    return 0
  fi

  require_cmd cargo
  mkdir -p "$CARGO_TARGET_DIR"
  if command -v sccache >/dev/null 2>&1 && [[ -z "${RUSTC_WRAPPER:-}" ]]; then
    export RUSTC_WRAPPER=sccache
  fi
  export CARGO_TARGET_DIR

  log "building cw-metal-worker, cw-metal-holder, cw-holder-init, cw-metal-vmm-shim"
  (
    cd "$ROOT"
    cargo build --locked \
      -p codewire-metal-worker --features hosted-guest --bin cw-metal-worker \
      -p codewire-metal-holder --bin cw-metal-holder --bin cw-holder-init \
      -p codewire-metal-vmm-shim --bin cw-metal-vmm-shim
  )

  cp "$CARGO_TARGET_DIR/debug/cw-metal-worker" "$BUILD_CTX/cw-metal-worker"
  cp "$CARGO_TARGET_DIR/debug/cw-metal-holder" "$BUILD_CTX/cw-metal-holder"
  cp "$CARGO_TARGET_DIR/debug/cw-holder-init" "$BUILD_CTX/cw-holder-init"
  cp "$CARGO_TARGET_DIR/debug/cw-metal-vmm-shim" "$BUILD_CTX/cw-metal-vmm-shim"
  if command -v strip >/dev/null 2>&1; then
    strip --strip-debug \
      "$BUILD_CTX/cw-metal-worker" \
      "$BUILD_CTX/cw-metal-holder" \
      "$BUILD_CTX/cw-holder-init" \
      "$BUILD_CTX/cw-metal-vmm-shim" || true
  fi

  log "packaging ${METAL_WORKER_IMAGE}"
  docker build -q -f "$DOCKERFILE" -t "$METAL_WORKER_IMAGE" "$BUILD_CTX" >/dev/null
}

# Build a CreateVmRequest JSON with a cryptographically signed inline_binding
# so the guest `cw __hosted-daemon` binds in-process without an external
# orchestration server.
build_vm_payload() {
  local vm_id="$1" env_id="$2" claim_uid="$3" daemon_token="$4" launch_mode_json="$5" volumes_json="${6:-[]}"
  python3 - "$EPOCH_SIGNING_KEY_HEX" "$vm_id" "$env_id" "$ORG_ID" "$claim_uid" "$daemon_token" "$launch_mode_json" "$volumes_json" <<'PY'
import hashlib, json, struct, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key_hex, vm_id, env_id, org_id, claim_uid, daemon_token, launch_mode_raw, volumes_raw = sys.argv[1:9]
priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_hex))

now = int(time.time())
issued_at = now - 5
expires_at = issued_at + 240
op_gen = 1
mig_epoch = 1
binding_sha = hashlib.sha256(daemon_token.encode("utf-8")).hexdigest()
working_dir = "/home/codewire"
server_url = "https://codewire.local"

def push_str(buf, s):
    b = s.encode("utf-8")
    buf.extend(struct.pack("<I", len(b)))
    buf.extend(b)

transcript = bytearray(b"codewire-inline-binding-v1\x00")
push_str(transcript, env_id)
push_str(transcript, claim_uid)
transcript.extend(struct.pack("<q", op_gen))
push_str(transcript, daemon_token)
push_str(transcript, "")  # projection_selection_sha256
push_str(transcript, "v1:none")  # managed_credential_clients
push_str(transcript, working_dir)
push_str(transcript, server_url)
transcript.append(0)  # interception = false
transcript.extend(struct.pack("<Q", mig_epoch))
push_str(transcript, binding_sha)
transcript.extend(struct.pack("<q", issued_at))
transcript.extend(struct.pack("<q", expires_at))
sig_hex = priv.sign(bytes(transcript)).hex()

payload = {
    "vm_id": vm_id,
    "environment_id": env_id,
    "organization_id": org_id,
    "claim_uid": claim_uid,
    "operation_generation": op_gen,
    "resources": {"vcpus": 1, "memory_mib": 1024, "disk_gib": 2},
    "launch_mode": json.loads(launch_mode_raw),
    "daemon_token": daemon_token,
    "egress_token": "kind-smoke-egress-token",
    "migration_epoch": mig_epoch,
    "inline_binding": {
        "environment_id": env_id,
        "pod_uid": claim_uid,
        "operation_generation": op_gen,
        "daemon_credential": daemon_token,
        "projection_selection_sha256": "",
        "managed_credential_clients": "v1:none",
        "working_directory": working_dir,
        "server_url": server_url,
        "interception": False,
        "migration_epoch": mig_epoch,
        "binding_token_sha256": binding_sha,
        "issued_at_unix_secs": issued_at,
        "expires_at_unix_secs": expires_at,
        "signature_hex": sig_hex,
    },
}
volumes = json.loads(volumes_raw)
if volumes:
    payload["volumes"] = volumes
print(json.dumps(payload))
PY
}

t0="$(date +%s)"

IFS=' ' read -r EPOCH_SIGNING_KEY_HEX EPOCH_PUBKEY_HEX < <(python3 - <<'PY'
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
priv = Ed25519PrivateKey.generate()
priv_raw = priv.private_bytes(
    serialization.Encoding.Raw,
    serialization.PrivateFormat.Raw,
    serialization.NoEncryption(),
)
pub_raw = priv.public_key().public_bytes(
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw,
)
print(priv_raw.hex(), pub_raw.hex())
PY
)

resolve_pod_runtime_image
ensure_workspace_disk_dir
build_metal_worker_image

IMAGE_DISK_ID="$(jq -r '.image_disk_id' "$WORKSPACE_DISK_DIR/record.json")"
IMAGE_DISK_BUILD_ID="$(jq -r '.build_id' "$WORKSPACE_DISK_DIR/record.json")"
IMAGE_MANIFEST_SHA256="$(jq -r '.manifest_sha256' "$WORKSPACE_DISK_DIR/record.json")"
[[ -n "$IMAGE_DISK_ID" && "$IMAGE_DISK_ID" != "null" \
  && -n "$IMAGE_DISK_BUILD_ID" && "$IMAGE_DISK_BUILD_ID" != "null" \
  && -n "$IMAGE_MANIFEST_SHA256" && "$IMAGE_MANIFEST_SHA256" != "null" ]] \
  || die "invalid record.json in ${WORKSPACE_DISK_DIR}"

if kind_cluster_listed "$KIND_CLUSTER_NAME"; then
  log "reusing existing Kind cluster ${KIND_CLUSTER_NAME}"
else
  log "creating Kind cluster ${KIND_CLUSTER_NAME} with /dev/kvm, /dev/net/tun, /dev/vhost-vsock"
  CREATED_CLUSTER=1
  kind create cluster \
    --name "$KIND_CLUSTER_NAME" \
    --image "$KIND_NODE_IMAGE" \
    --config "$CLUSTER_CONFIG" \
    --wait 120s
fi

# Kind's systemd resets /dev/kvm and /dev/vhost-vsock to 0660 root:kvm at boot,
# blocking Cloud Hypervisor children dropped to per-VM UIDs (200000+).
docker exec "$NODE_CONTAINER" chmod 0666 /dev/kvm /dev/net/tun /dev/vhost-vsock

log "staging workspace disk (${IMAGE_DISK_ID:0:12}/${IMAGE_DISK_BUILD_ID:0:12}) into ${NODE_CONTAINER}"
docker exec "$NODE_CONTAINER" mkdir -p /var/lib/cw-metal-workspace-disk
docker cp "$WORKSPACE_DISK_DIR/image.raw" "${NODE_CONTAINER}:/var/lib/cw-metal-workspace-disk/image.raw"
docker cp "$WORKSPACE_DISK_DIR/record.json" "${NODE_CONTAINER}:/var/lib/cw-metal-workspace-disk/record.json"
docker cp "$WORKSPACE_DISK_DIR/config.json" "${NODE_CONTAINER}:/var/lib/cw-metal-workspace-disk/config.json"
docker cp "$CW_HOST_BIN" "${NODE_CONTAINER}:/usr/local/bin/cw"
docker exec "$NODE_CONTAINER" sh -eu -c '
  chown 0:0 /var/lib/cw-metal-workspace-disk /var/lib/cw-metal-workspace-disk/* /usr/local/bin/cw
  chmod 0555 /var/lib/cw-metal-workspace-disk
  chmod 0444 /var/lib/cw-metal-workspace-disk/*
  chmod 0755 /usr/local/bin/cw
'

log "loading local images into ${KIND_CLUSTER_NAME}"
kind load docker-image --name "$KIND_CLUSTER_NAME" "$METAL_WORKER_IMAGE" "$LOCAL_POD_RUNTIME_TAG"

log "applying local-kind-metal-v2 overlay"
kustomize build "$OVERLAY_DIR" | kubectl --context "$CONTEXT" apply -f -
BINDING_CA_PATCH="$(python3 - <<'PY'
import datetime, json
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

key = ec.generate_private_key(ec.SECP256R1())
subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "codewire-kind-smoke-ca")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(subject)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=1))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(key, hashes.SHA256())
)
pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
print(json.dumps({"data": {"ca.crt": pem}}))
PY
)"
kube patch secret cw-metal-worker-auth --type merge \
  -p "{\"stringData\":{\"epoch_verifier_pubkey\":\"${EPOCH_PUBKEY_HEX}\"}}" >/dev/null
kube patch configmap cw-metal-worker-local-image --type merge \
  -p "{\"data\":{\"workspace_image\":\"codewire-workspace@sha256:${IMAGE_MANIFEST_SHA256}\",\"image_disk_id\":\"${IMAGE_DISK_ID}\",\"image_disk_build_id\":\"${IMAGE_DISK_BUILD_ID}\"}}" >/dev/null
kube patch configmap cw-metal-worker-binding-roots --type merge \
  -p "$BINDING_CA_PATCH" >/dev/null
kube rollout restart daemonset/cw-metal-worker >/dev/null

wait_pod_ready() {
  local selector="$1"
  local pod=""
  for _ in $(seq 1 60); do
    pod="$(kube get pod -l "$selector" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
    [[ -n "$pod" ]] && break
    sleep 0.5
  done
  [[ -n "$pod" ]] || die "no Pod matched selector ${selector} within 30s"
  kube wait --for=condition=Ready "pod/${pod}" --timeout=180s
}

log "waiting for 2-Pod cw-metal-vmm-holder (OnDelete) and cw-metal-worker (RollingUpdate + warm standby)"
wait_pod_ready "app.kubernetes.io/name=cw-metal-vmm-holder"
kube rollout status daemonset/cw-metal-worker --timeout=180s

holder_pod="$(kube get pod -l app.kubernetes.io/name=cw-metal-vmm-holder -o jsonpath='{.items[0].metadata.name}')"
holder_uid="$(kube get pod "$holder_pod" -o jsonpath='{.metadata.uid}')"
worker_pod="$(kube get pod -l app.kubernetes.io/name=cw-metal-worker -o jsonpath='{.items[0].metadata.name}')"
worker_uid="$(kube get pod "$worker_pod" -o jsonpath='{.metadata.uid}')"
worker_ip="$(kube get pod "$worker_pod" -o jsonpath='{.status.podIP}')"
[[ -n "$holder_pod" && -n "$worker_pod" && -n "$worker_ip" ]] || die "expected both holder and worker Pods Running"

log "check 1/6: verifying 2-Pod topology, holder.sock, RBAC, and NetworkPolicy parity"
holder_sa="$(kube get pod "$holder_pod" -o jsonpath='{.spec.serviceAccountName}')"
worker_sa="$(kube get pod "$worker_pod" -o jsonpath='{.spec.serviceAccountName}')"
[[ "$holder_sa" == "cw-metal-worker" && "$worker_sa" == "cw-metal-worker" ]] \
  || die "unexpected ServiceAccounts: holder=${holder_sa} worker=${worker_sa}"

kube exec "$worker_pod" -- test -S /var/lib/cw-metal-holder/holder.sock \
  || die "holder.sock missing inside ${worker_pod}"

orch_can_list="$(kubectl --context "$CONTEXT" auth can-i list pods \
  --as=system:serviceaccount:default:codewire-orchestration -n default 2>/dev/null || true)"
[[ "$orch_can_list" == "yes" ]] \
  || die "orchestration SA cannot list pods for holder attestation (got: ${orch_can_list})"

worker_can_list="$(kubectl --context "$CONTEXT" auth can-i list pods \
  --as=system:serviceaccount:default:cw-metal-worker -n default 2>/dev/null || true)"
[[ "$worker_can_list" == "no" ]] \
  || die "cw-metal-worker SA unexpectedly allowed to list pods (got: ${worker_can_list})"

for np in \
  cw-metal-worker \
  cw-metal-vmm-holder-hosted-guest-egress \
  cw-metal-worker-hosted-guest-egress \
  codewire-egress-metal-worker-ingress \
  codewire-orchestration-metal-worker-binding-ingress; do
  kube get networkpolicy "$np" >/dev/null || die "missing NetworkPolicy/${np}"
done
log "ok check=topology_rbac_netpol holder=${holder_pod} worker=${worker_pod}"

log "check 2/6: claiming warm standby VM and verifying guest exec + boot_id"
wait_worker_readyz "$worker_ip"

cap_json="$(worker_curl "$worker_ip" "/v1/capacity")"
printf '%s\n' "$cap_json" | jq -e '.total_vcpus >= 1 and .total_memory_mib >= 1024' >/dev/null \
  || die "unexpected /v1/capacity response: ${cap_json}"

standby_pids_before="$(find_ch_pids_in_holder "$holder_pod")"
[[ -n "$standby_pids_before" ]] \
  || die "expected at least one warm standby cloud-hypervisor process inside ${holder_pod}"

TS="$(date +%s)"
VM_PRIMARY="kind-smoke-primary-${TS}"
DAEMON_TOKEN_PRIMARY="kind-smoke-daemon-primary-${TS}"
create_primary_payload="$(build_vm_payload \
  "$VM_PRIMARY" \
  "00000000-0000-4000-8000-000000000001" \
  "10000000-0000-4000-8000-000000000001" \
  "$DAEMON_TOKEN_PRIMARY" \
  '{"kind":"cold_boot"}')"

create_resp="$(worker_curl "$worker_ip" "/v1/vms" -X POST -H "Content-Type: application/json" -d "$create_primary_payload")"
[[ "$(printf '%s\n' "$create_resp" | jq -r '.phase')" == "running" ]] \
  || die "expected primary VM phase=running after create, got: ${create_resp}"

boot_id_before="$(vm_exec_wait "$worker_ip" "$VM_PRIMARY" "$DAEMON_TOKEN_PRIMARY" cat /proc/sys/kernel/random/boot_id | tr -d '[:space:]')"
[[ -n "$boot_id_before" ]] || die "failed to read guest boot_id from ${VM_PRIMARY}"
primary_ch_pid="$(find_vm_ch_pid_in_holder "$holder_pod" "$VM_PRIMARY")"
if [[ -z "$primary_ch_pid" ]]; then
  # Standby-claimed VMs keep their prebooted standby cmdline; verify at least
  # one pre-claim standby PID is still alive in the holder.
  for pid in $standby_pids_before; do
    if kube exec "$holder_pod" -- test -d "/proc/${pid}" 2>/dev/null; then
      primary_ch_pid="$pid"
      break
    fi
  done
fi
[[ -n "$primary_ch_pid" ]] || die "could not identify cloud-hypervisor PID for ${VM_PRIMARY}"
log "ok check=standby_claim_exec vm_id=${VM_PRIMARY} ch_pid=${primary_ch_pid} boot_id=${boot_id_before}"

log "check 3/6: persistent volume attach -> write -> detach -> re-attach -> verify"
VOL_ID="kind-smoke-vol-${TS}"
vol_req="$(jq -cn --arg vol_id "$VOL_ID" --arg org_id "$ORG_ID" \
  '{ volume_id: $vol_id, organization_id: $org_id, size_gib: 1 }')"
worker_curl "$worker_ip" "/v1/volumes" -X POST -H "Content-Type: application/json" -d "$vol_req" >/dev/null

VM_VOL_A="kind-smoke-vola-${TS}"
DAEMON_TOKEN_VOL_A="kind-smoke-daemon-vola-${TS}"
vol_attach_json="$(jq -cn --arg vol_id "$VOL_ID" \
  '[{ volume_id: $vol_id, serial: "CWVOL0", mount_path: "/data", read_only: false, size_gib: 1 }]')"
vol_vm_a_payload="$(build_vm_payload \
  "$VM_VOL_A" \
  "00000000-0000-4000-8000-000000000011" \
  "10000000-0000-4000-8000-000000000011" \
  "$DAEMON_TOKEN_VOL_A" \
  '{"kind":"cold_boot"}' \
  "$vol_attach_json")"

worker_curl "$worker_ip" "/v1/vms" -X POST -H "Content-Type: application/json" -d "$vol_vm_a_payload" >/dev/null
VOL_MARKER="vol-persist-${TS}"
vm_exec_wait "$worker_ip" "$VM_VOL_A" "$DAEMON_TOKEN_VOL_A" /bin/sh -eu -c \
  "printf '%s\n' '${VOL_MARKER}' > /data/persist.txt && sync" >/dev/null

worker_curl "$worker_ip" "/v1/vms/${VM_VOL_A}" -X DELETE >/dev/null
vol_after_detach="$(worker_curl "$worker_ip" "/v1/volumes/${VOL_ID}")"
[[ "$(printf '%s\n' "$vol_after_detach" | jq -r '.attached_vm_id // empty')" == "" ]] \
  || die "expected volume ${VOL_ID} detached after destroy, got: ${vol_after_detach}"

VM_VOL_B="kind-smoke-volb-${TS}"
DAEMON_TOKEN_VOL_B="kind-smoke-daemon-volb-${TS}"
vol_vm_b_payload="$(build_vm_payload \
  "$VM_VOL_B" \
  "00000000-0000-4000-8000-000000000012" \
  "10000000-0000-4000-8000-000000000012" \
  "$DAEMON_TOKEN_VOL_B" \
  '{"kind":"cold_boot"}' \
  "$vol_attach_json")"

worker_curl "$worker_ip" "/v1/vms" -X POST -H "Content-Type: application/json" -d "$vol_vm_b_payload" >/dev/null
vol_readback="$(vm_exec_wait "$worker_ip" "$VM_VOL_B" "$DAEMON_TOKEN_VOL_B" cat /data/persist.txt | tr -d '[:space:]')"
[[ "$vol_readback" == "$VOL_MARKER" ]] \
  || die "volume data mismatch after re-attach (expected=${VOL_MARKER} got=${vol_readback})"

worker_curl "$worker_ip" "/v1/vms/${VM_VOL_B}" -X DELETE >/dev/null
worker_curl "$worker_ip" "/v1/volumes/${VOL_ID}" -X DELETE >/dev/null
log "ok check=volume_attach_detach volume_id=${VOL_ID} marker=${VOL_MARKER}"

log "check 4/6: snapshot/fork capture and restore verification"
SNAP_MARKER="snap-fork-${TS}"
vm_exec "$worker_ip" "$VM_PRIMARY" "$DAEMON_TOKEN_PRIMARY" /bin/sh -eu -c \
  "printf '%s\n' '${SNAP_MARKER}' > /home/codewire/snap-marker.txt && sync" >/dev/null

FORK_CAPTURE="cw-fork-${TS}"
fork_cap_req="$(jq -cn \
  --arg src "$VM_PRIMARY" \
  --arg name "$FORK_CAPTURE" \
  --arg org_id "$ORG_ID" \
  '{ source_vm_id: $src, capture_name: $name, organization_id: $org_id, stage: "kept", volume_mode: "standard-vm" }')"
worker_curl "$worker_ip" "/v1/captures" -X POST -H "Content-Type: application/json" -d "$fork_cap_req" >/dev/null

VM_FORK="kind-smoke-fork-${TS}"
DAEMON_TOKEN_FORK="kind-smoke-daemon-fork-${TS}"
fork_vm_payload="$(build_vm_payload \
  "$VM_FORK" \
  "00000000-0000-4000-8000-000000000021" \
  "10000000-0000-4000-8000-000000000021" \
  "$DAEMON_TOKEN_FORK" \
  "$(jq -cn --arg cap "$FORK_CAPTURE" '{kind:"capture_restore",capture_name:$cap}')")"

worker_curl "$worker_ip" "/v1/vms" -X POST -H "Content-Type: application/json" -d "$fork_vm_payload" >/dev/null
fork_readback="$(vm_exec_wait "$worker_ip" "$VM_FORK" "$DAEMON_TOKEN_FORK" cat /home/codewire/snap-marker.txt | tr -d '[:space:]')"
[[ "$fork_readback" == "$SNAP_MARKER" ]] \
  || die "snapshot/fork marker mismatch (expected=${SNAP_MARKER} got=${fork_readback})"

worker_curl "$worker_ip" "/v1/vms/${VM_FORK}" -X DELETE >/dev/null
worker_curl "$worker_ip" "/v1/captures/${FORK_CAPTURE}" -X DELETE >/dev/null
log "ok check=snapshot_fork capture=${FORK_CAPTURE} marker=${SNAP_MARKER}"

log "check 5/6: live checkpoint/restore verification"
CKPT_MARKER="ckpt-restore-${TS}"
vm_exec "$worker_ip" "$VM_PRIMARY" "$DAEMON_TOKEN_PRIMARY" /bin/sh -eu -c \
  "printf '%s\n' '${CKPT_MARKER}' > /home/codewire/ckpt-marker.txt && sync" >/dev/null

suspend_resp="$(worker_curl "$worker_ip" "/v1/vms/${VM_PRIMARY}/suspend" -X POST)"
[[ "$(printf '%s\n' "$suspend_resp" | jq -r '.phase')" == "paused" ]] \
  || die "expected VM phase=paused after suspend, got: ${suspend_resp}"

CKPT_CAPTURE="cw-ckpt-${TS}"
ckpt_cap_req="$(jq -cn \
  --arg src "$VM_PRIMARY" \
  --arg name "$CKPT_CAPTURE" \
  --arg org_id "$ORG_ID" \
  '{ source_vm_id: $src, capture_name: $name, organization_id: $org_id, stage: "kept", volume_mode: "standard-vm-live-checkpoint" }')"
worker_curl "$worker_ip" "/v1/captures" -X POST -H "Content-Type: application/json" -d "$ckpt_cap_req" >/dev/null

resume_resp="$(worker_curl "$worker_ip" "/v1/vms/${VM_PRIMARY}/resume" -X POST)"
[[ "$(printf '%s\n' "$resume_resp" | jq -r '.phase')" == "running" ]] \
  || die "expected VM phase=running after resume, got: ${resume_resp}"

boot_id_post_resume="$(vm_exec_wait "$worker_ip" "$VM_PRIMARY" "$DAEMON_TOKEN_PRIMARY" cat /proc/sys/kernel/random/boot_id | tr -d '[:space:]')"
[[ "$boot_id_post_resume" == "$boot_id_before" ]] \
  || die "primary VM boot_id changed across suspend/resume (before=${boot_id_before} after=${boot_id_post_resume})"

VM_RESTORE="kind-smoke-restore-${TS}"
DAEMON_TOKEN_RESTORE="kind-smoke-daemon-restore-${TS}"
restore_vm_payload="$(build_vm_payload \
  "$VM_RESTORE" \
  "00000000-0000-4000-8000-000000000031" \
  "10000000-0000-4000-8000-000000000031" \
  "$DAEMON_TOKEN_RESTORE" \
  "$(jq -cn --arg cap "$CKPT_CAPTURE" '{kind:"capture_restore",capture_name:$cap}')")"

worker_curl "$worker_ip" "/v1/vms" -X POST -H "Content-Type: application/json" -d "$restore_vm_payload" >/dev/null
restore_readback="$(vm_exec_wait "$worker_ip" "$VM_RESTORE" "$DAEMON_TOKEN_RESTORE" cat /home/codewire/ckpt-marker.txt | tr -d '[:space:]')"
[[ "$restore_readback" == "$CKPT_MARKER" ]] \
  || die "checkpoint/restore marker mismatch (expected=${CKPT_MARKER} got=${restore_readback})"

worker_curl "$worker_ip" "/v1/vms/${VM_RESTORE}" -X DELETE >/dev/null
worker_curl "$worker_ip" "/v1/captures/${CKPT_CAPTURE}" -X DELETE >/dev/null
log "ok check=checkpoint_restore capture=${CKPT_CAPTURE} marker=${CKPT_MARKER}"

if [[ "$CHECK_LIVE_ADOPTION" == "1" ]]; then
  log "check 6/6: live cw-metal-worker Pod restart adoption (same boot_id + working exec)"
  kube delete pod "$worker_pod" --wait=true >/dev/null
  kube rollout status daemonset/cw-metal-worker --timeout=180s

  new_worker_pod="$(kube get pod -l app.kubernetes.io/name=cw-metal-worker -o jsonpath='{.items[0].metadata.name}')"
  new_worker_uid="$(kube get pod "$new_worker_pod" -o jsonpath='{.metadata.uid}')"
  new_worker_ip="$(kube get pod "$new_worker_pod" -o jsonpath='{.status.podIP}')"
  [[ "$new_worker_uid" != "$worker_uid" ]] \
    || die "expected a fresh cw-metal-worker Pod UID after restart"

  holder_uid_after="$(kube get pod "$holder_pod" -o jsonpath='{.metadata.uid}')"
  [[ "$holder_uid_after" == "$holder_uid" ]] \
    || die "cw-metal-vmm-holder Pod restarted unexpectedly"

  kube exec "$holder_pod" -- test -d "/proc/${primary_ch_pid}" \
    || die "cloud-hypervisor PID ${primary_ch_pid} did not survive cw-metal-worker restart"

  wait_worker_readyz "$new_worker_ip"

  adopted_resp="$(worker_curl "$new_worker_ip" "/v1/vms/${VM_PRIMARY}")"
  [[ "$(printf '%s\n' "$adopted_resp" | jq -r '.phase')" == "running" ]] \
    || die "restarted cw-metal-worker did not re-adopt running VM ${VM_PRIMARY}: ${adopted_resp}"

  boot_id_after="$(vm_exec_wait "$new_worker_ip" "$VM_PRIMARY" "$DAEMON_TOKEN_PRIMARY" cat /proc/sys/kernel/random/boot_id | tr -d '[:space:]')"
  [[ "$boot_id_after" == "$boot_id_before" ]] \
    || die "standby-claimed VM boot_id changed across worker restart (before=${boot_id_before} after=${boot_id_after})"

  exec_probe="$(vm_exec "$new_worker_ip" "$VM_PRIMARY" "$DAEMON_TOKEN_PRIMARY" /bin/sh -eu -c 'printf "adopted-exec-ok\n"' | tr -d '[:space:]')"
  [[ "$exec_probe" == "adopted-exec-ok" ]] \
    || die "exec probe failed after worker restart adoption (got=${exec_probe})"
  log "ok check=worker_restart_live_adoption new_worker=${new_worker_pod} ch_pid=${primary_ch_pid} boot_id=${boot_id_after}"

  worker_curl "$new_worker_ip" "/v1/vms/${VM_PRIMARY}" -X DELETE >/dev/null
  remaining_vms="$(worker_curl "$new_worker_ip" "/v1/vms" | jq 'length')"
  [[ "$remaining_vms" == "0" ]] || die "expected 0 VMs after destroy, got ${remaining_vms}"
else
  log "check 6/6: destroying primary VM and verifying cw-metal-worker Pod restart reconnect"
  worker_curl "$worker_ip" "/v1/vms/${VM_PRIMARY}" -X DELETE >/dev/null
  remaining_vms="$(worker_curl "$worker_ip" "/v1/vms" | jq 'length')"
  [[ "$remaining_vms" == "0" ]] || die "expected 0 VMs after destroy, got ${remaining_vms}"

  kube delete pod "$worker_pod" --wait=true >/dev/null
  kube rollout status daemonset/cw-metal-worker --timeout=180s

  new_worker_pod="$(kube get pod -l app.kubernetes.io/name=cw-metal-worker -o jsonpath='{.items[0].metadata.name}')"
  new_worker_uid="$(kube get pod "$new_worker_pod" -o jsonpath='{.metadata.uid}')"
  new_worker_ip="$(kube get pod "$new_worker_pod" -o jsonpath='{.status.podIP}')"
  [[ "$new_worker_uid" != "$worker_uid" ]] \
    || die "expected a fresh cw-metal-worker Pod UID after restart"

  holder_uid_after="$(kube get pod "$holder_pod" -o jsonpath='{.metadata.uid}')"
  [[ "$holder_uid_after" == "$holder_uid" ]] \
    || die "cw-metal-vmm-holder Pod restarted unexpectedly"

  wait_worker_readyz "$new_worker_ip"
  worker_curl "$new_worker_ip" "/v1/capacity" | jq -e '.total_vcpus >= 1' >/dev/null \
    || die "restarted cw-metal-worker failed /v1/capacity check"
  log "ok check=worker_restart_reconnect new_worker=${new_worker_pod} holder_uid=${holder_uid_after}"
fi

elapsed=$(( $(date +%s) - t0 ))
log "PASS all 6 Metal V2 Kind KVM checks in ${elapsed}s"
