use std::fmt;

use tonic::metadata::{Ascii, MetadataValue};

pub const DAEMON_AUTH_TOKEN_HEADER: &str = "x-codewire-daemon-token";
/// Fixed-purpose hosted exec could not certify a clean terminal child status.
/// Lifecycle callers must recover the exact Pod on this status, conservatively
/// including a real child that exits with the same code.
pub const HOSTED_EXEC_AMBIGUOUS_EXIT_CODE: i32 = 125;
/// What the environment daemon answers for a launch whose environment
/// projection was refused, expired or cancelled before the program started:
/// the launcher never executed it. The host words it for the person (#5866).
pub const LAUNCH_PROJECTION_DENIED: &str = "environment launch denied or expired";
/// Exact projected-token purpose for a workspace authenticating credential
/// access through the credential relay, not the Kubernetes API.
pub const CREDENTIAL_WORKSPACE_TOKEN_AUDIENCE: &str = "codewire.internal.credential-workspace.v1";
/// Exact projected-token purpose for orchestration relaying a bound
/// workspace daemon's credential bridge to the isolated credential broker.
/// The broker pins it to [`CREDENTIAL_RELAY_SERVICE_ACCOUNT`] in its own
/// (server) namespace; it authorizes no other exchange.
pub const CREDENTIAL_RELAY_TOKEN_AUDIENCE: &str = "codewire.internal.credential-relay.v1";
/// The only service account that may present a credential-relay token.
pub const CREDENTIAL_RELAY_SERVICE_ACCOUNT: &str = "codewire-orchestration";
pub const CREDENTIAL_RELAY_TOKEN_MOUNT_PATH: &str = "/var/run/secrets/codewire/credential-relay";
pub const CREDENTIAL_RELAY_TOKEN_PATH: &str = "/var/run/secrets/codewire/credential-relay/token";
pub const CREDENTIAL_RELAY_TOKEN_EXPIRATION_SECONDS: i64 = 600;
/// The public UDP relay's data-plane port, the one relay port a workspace may
/// reach.
pub const UDP_RELAY_DATA_PORT: u16 = 41641;
/// The DERP servers' STUN port, the one DERP port a workspace may reach
/// directly; DERP itself is reached through the public edge.
pub const DERP_STUN_PORT: u16 = 3478;
/// The service account every workspace Pod runs as. A workspace-binding token
/// is accepted only for it.
pub const SANDBOX_SERVICE_ACCOUNT: &str = "codewire-sandbox";
/// Orchestration's internal Connect listener behind TLS, which Mesh calls.
pub const ORCHESTRATION_INTERNAL_TLS_PORT: u16 = 8088;
/// Exact projected-token purpose for an identity-free workspace Pod fetching
/// its own binding from the dedicated workspace-binding listener. It is
/// distinct from the credential audiences, so a token
/// projected for this purpose cannot be replayed against any other exchange.
pub const WORKSPACE_BINDING_TOKEN_AUDIENCE: &str = "codewire.internal.workspace-binding.v1";
pub const WORKSPACE_BINDING_TOKEN_MOUNT_PATH: &str = "/var/run/secrets/codewire/workspace-binding";
pub const WORKSPACE_BINDING_TOKEN_PATH: &str = "/var/run/secrets/codewire/workspace-binding/token";
/// Host-only projected-token purpose for `cw __pod-runtime` calling
/// `WorkspaceBindingService.IssueSandboxApiToken` on `:8087` (#8587). Never
/// forwarded into the guest VM so a compromised guest holding the
/// workspace-binding token cannot mint raw `cwsb_` tokens directly.
pub const SANDBOX_API_PROXY_TOKEN_AUDIENCE: &str = "codewire.internal.sandbox-api-proxy.v1";
pub const SANDBOX_API_PROXY_TOKEN_MOUNT_PATH: &str = "/var/run/secrets/codewire/sandbox-api-proxy";
pub const SANDBOX_API_PROXY_TOKEN_PATH: &str = "/var/run/secrets/codewire/sandbox-api-proxy/token";
pub const SANDBOX_API_PROXY_TOKEN_EXPIRATION_SECONDS: i64 = 600;
/// Read-only mount where a confidential SEV-SNP guest's PID 1 places the
/// Trustee EAR attestation receipt and sanitized hardware report metadata for
/// `cw __hosted-daemon` to submit once to `WorkspaceBindingService` (#76, #2321).
pub const CONFIDENTIAL_ATTESTATION_EVIDENCE_MOUNT_PATH: &str =
    "/run/codewire-confidential-attestation";
pub const CONFIDENTIAL_ATTESTATION_EVIDENCE_FILE: &str =
    "/run/codewire-confidential-attestation/evidence.json";
pub const WORKSPACE_BINDING_TOKEN_EXPIRATION_SECONDS: i64 = 600;
/// Dedicated orchestration listener that serves only `WorkspaceBindingService`.
pub const WORKSPACE_BINDING_PORT: u16 = 8087;
/// Exact projected-token purpose for a broker-mode workspace Pod opening its
/// egress stream to the cw-egress on its node (#4000). cw-egress forwards it
/// to orchestration, which reviews it for [`SANDBOX_SERVICE_ACCOUNT`].
pub const EGRESS_TOKEN_AUDIENCE: &str = "codewire.internal.egress.v1";
pub const EGRESS_TOKEN_MOUNT_PATH: &str = "/var/run/secrets/codewire/egress";
pub const EGRESS_TOKEN_PATH: &str = "/var/run/secrets/codewire/egress/token";
pub const EGRESS_TOKEN_EXPIRATION_SECONDS: i64 = 600;
/// Exact projected-token purpose for `cw-metal-worker` opening Phase-1
/// `ImagePull` egress streams to pre-seed public/Zot base OCI images (#8109).
/// Orchestration accepts it strictly for [`METAL_WORKER_SERVICE_ACCOUNT`] in
/// its own (server) namespace and strictly on `image_pull=true` streams; it
/// never authorizes workload, bound, interception, or front-door streams.
pub const METAL_WORKER_IMAGE_PULL_TOKEN_AUDIENCE: &str =
    "codewire.internal.metal-worker-image-pull.v1";
/// The only service account that may present a metal-worker image-pull token.
pub const METAL_WORKER_SERVICE_ACCOUNT: &str = "cw-metal-worker";
/// cw-egress's stream address on the Pod's node, as `address:port`. A Pod
/// without it has no hosted egress, and its daemon opens no stream.
pub const EGRESS_STREAM_ADDR_ENV: &str = "CODEWIRE_EGRESS_STREAM_ADDR";
/// The cluster DNS Service's bare IPv4 address, the egress self-check's DNS
/// target (port 53). Missing or unparsable fails the check closed.
pub const CLUSTER_DNS_IP_ENV: &str = "CODEWIRE_CLUSTER_DNS_IP";
/// The binding Service's `address:port` for a hosted egress Pod, which
/// resolves no names. The binding URL keeps the TLS name.
pub const WORKSPACE_BINDING_ADDR_ENV: &str = "CODEWIRE_WORKSPACE_BINDING_ADDR";
/// The public gateway's in-cluster `address:port` for a hosted egress Pod:
/// the tailnet coordinator's address when [`COORDINATOR_ADDR_ENV`] is unset,
/// as the coordinator URL falls back to the API URL.
pub const API_ADDR_ENV: &str = "CODEWIRE_API_ADDR";
/// The tailnet coordinator's in-cluster `address:port`, when it is not the
/// API's. Its URL, from the access grant, keeps the TLS name.
pub const COORDINATOR_ADDR_ENV: &str = "CODEWIRE_COORDINATOR_ADDR";
/// Mesh's in-cluster `address:port`, rendered only with a Mesh URL.
pub const MESH_ADDR_ENV: &str = "CODEWIRE_MESH_ADDR";
/// The deployment's own DERP relay as `hostname=address:port`: the DERP map
/// node with that hostname is dialled at that address, under that name.
pub const DERP_ADDR_ENV: &str = "CODEWIRE_DERP_ADDR";
/// Set to `true` by `pod-runtime` when it terminates the workspace tailnet on
/// the host side over Pod `0.0.0.0:31000`, instructing the guest hosted daemon
/// to skip starting its own tailnet peer while continuing to serve SSH, Mesh,
/// identity files, and hosted egress.
pub const TAILNET_HOST_TERMINATED_ENV: &str = "CODEWIRE_TAILNET_HOST_TERMINATED";
/// Set to `true` on `preload: "browser"` warm-pool `standard` Pods (#7566) to
/// start headless Chromium (`1280x720`, `about:blank`) before the unbound VM
/// pauses under `WARM_IDLE_PAUSE_GRACE`.
pub const PREWARM_BROWSER_ENV: &str = "CODEWIRE_PREWARM_BROWSER";
/// Where a hosted egress daemon installs the egress trust before it serves:
/// the interception CA, or a comment-only file for none (#4001). The
/// daemon's launches name it as `NODE_EXTRA_CA_CERTS` while there is a CA.
pub const HOSTED_EGRESS_TRUST_CA_PATH: &str = "/codewire/run/egress-trust/ca.pem";
/// Beside [`HOSTED_EGRESS_TRUST_CA_PATH`] while there is a CA: the image's
/// own system bundle followed by it, which a launch names as
/// `CODEX_CA_CERTIFICATE` while the Codex client is selected (#6072).
pub const HOSTED_EGRESS_TRUST_BUNDLE_PATH: &str = "/codewire/run/egress-trust/ca-certificates.crt";
/// Beside [`HOSTED_EGRESS_TRUST_CA_PATH`] while there is a CA: a pure-Rust
/// JKS v2 truststore (password `changeit`) merging the image's system roots
/// and the front-door CA so Java/JVM/Gradle runtimes trust intercepted hosts
/// without depending on `keytool` (#7993).
pub const HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH: &str = "/codewire/run/egress-trust/cacerts.jks";
/// Where a local VM guest mounts its published trust bundle (the image's own
/// system bundle followed by the front door's CA), read-only inside the
/// workspace container (#3999, #4001, #5043).
pub const LOCAL_EGRESS_TRUST_BUNDLE_PATH: &str = "/run/codewire-host/ca-certificates.crt";
/// Where a local VM guest mounts its published JKS v2 truststore (the image's
/// system roots plus the front door's CA), read-only inside the workspace
/// container (#7993).
pub const LOCAL_EGRESS_TRUST_JAVA_CACERTS_PATH: &str = "/run/codewire-host/cacerts.jks";
/// Beside [`HOSTED_EGRESS_TRUST_CA_PATH`] while there is a CA: a single
/// `SSL_CERT_DIR` directory holding the front-door CA under its OpenSSL
/// subject-hash name (`<hash>.0`) alongside live symlinks to the image's
/// `/etc/ssl/certs` entries (including `ca-certificates.crt`), so OpenSSL,
/// Go (`gh`, `agy`), and Rust CLIs using `openssl-probe` /
/// `rustls-native-certs` (`fj`) trust both the front door and the image's
/// roots without colon-separated paths (#4001, #7610).
pub const HOSTED_EGRESS_TRUST_CA_DIR: &str = "/codewire/run/egress-trust/ca.d";
/// Marker written by the pinned `egress-tunnel` native sidecar in a `gvisor`
/// Pod once its first self-check has passed and the egress trust files are in
/// place (#6935). The sidecar's `startupProbe` checks this file so `workspace`
/// does not start before the tunnel and trust roots are ready.
pub const HOSTED_EGRESS_TRUST_READY_PATH: &str = "/codewire/run/egress-trust/ready";
/// Set to `1` on the `workspace` container of a `gvisor` Pod (#6935) when the
/// pinned `egress-tunnel` native sidecar owns `cwegress0` and the egress JWT,
/// instructing `cw __hosted-daemon` to keep broker platform dials via `eth0`
/// and read the read-only trust files without spawning a duplicate TUN loop.
pub const EGRESS_SIDECAR_ENV: &str = "CODEWIRE_EGRESS_SIDECAR";
/// Exact projected-token purpose for cw-egress calling orchestration's
/// `EgressService`. Orchestration accepts it only for
/// [`EGRESS_NODE_SERVICE_ACCOUNT`] in its own (server) namespace, and reads
/// the caller's node from the caller's live Pod.
pub const EGRESS_NODE_TOKEN_AUDIENCE: &str = "codewire.internal.egress-node.v1";
/// The only service account that may present an egress-node token.
pub const EGRESS_NODE_SERVICE_ACCOUNT: &str = "codewire-egress";
/// Exact projected-token purpose for the credential service calling
/// orchestration's `SandboxAuditService` to report credential uses (#6189).
/// Orchestration accepts it only for [`CREDENTIAL_SERVICE_SERVICE_ACCOUNT`]
/// in its own (server) namespace.
pub const CREDENTIAL_SERVICE_TOKEN_AUDIENCE: &str = "codewire.internal.credential-service.v1";
/// The only service account that may present a credential-service token.
pub const CREDENTIAL_SERVICE_SERVICE_ACCOUNT: &str = "codewire-credential-service";
/// Exact projected-token purpose for the coordinator calling orchestration's
/// `SandboxAuditService` to report client access (#6189). Orchestration
/// accepts it only for [`COORDINATOR_SERVICE_ACCOUNT`] in its own (server)
/// namespace.
pub const COORDINATOR_TOKEN_AUDIENCE: &str = "codewire.internal.coordinator.v1";
/// The only service account that may present a coordinator token.
pub const COORDINATOR_SERVICE_ACCOUNT: &str = "codewire-coordinator";
/// The most credential-use folds one binding holds between two reports, and
/// so the most one `ReportCredentialUses` call carries (#6189). The broker
/// bounds its folds by it and orchestration refuses a larger report whole, so
/// both read this one value.
pub const CREDENTIAL_USES_PER_REPORT: usize = 256;
/// cw-egress's stream port, on the Pod network, reached through its
/// node-local Service.
pub const EGRESS_STREAM_PORT: u16 = 8089;
/// The settings `cw __pod-runtime` reads in a `standard` workspace Pod
/// (#5602), which orchestration renders: the VM's vCPUs (1 to 32), its
/// memory in MiB (128 to 65536) and the size in MiB of its home and
/// workspace disk, a file on the Sandbox's volume.
pub const POD_RUNTIME_VCPUS_ENV: &str = "CODEWIRE_VM_VCPUS";
pub const POD_RUNTIME_MEMORY_MIB_ENV: &str = "CODEWIRE_VM_MEMORY_MIB";
pub const POD_RUNTIME_STATE_DISK_MIB_ENV: &str = "CODEWIRE_VM_STATE_DISK_MIB";
/// The size in MiB of the VM's rootfs overlay upper disk (`CWROOT1` /
/// `root.raw`), a sparse file on the Sandbox's volume beside the state disk
/// (#7118). When absent on Sandboxes rendered before scaled root disks, the
/// runtime keeps its historical 4,096 MiB default.
pub const POD_RUNTIME_ROOT_DISK_MIB_ENV: &str = "CODEWIRE_VM_ROOT_DISK_MIB";
/// The size in MiB of the VM's Docker data disk, a file on the Sandbox's
/// volume beside the state disk (#5602). The runtime creates it whenever it
/// is missing: its data is disposable.
pub const POD_RUNTIME_DOCKER_DISK_MIB_ENV: &str = "CODEWIRE_VM_DOCKER_DISK_MIB";
/// Whether the Sandbox's volume has held its workspace: `new` until its
/// daemon's first bind is answered, `existing` once bound (after which the
/// runtime never creates the state disk and a missing one fails the boot), or
/// `receive-migration` for a target Pod receiving a Cloud Hypervisor live
/// migration over an ephemeral one-shot mTLS tunnel (#8023).
pub const POD_RUNTIME_VM_STATE_ENV: &str = "CODEWIRE_VM_STATE";
pub const POD_RUNTIME_VM_STATE_NEW: &str = "new";
pub const POD_RUNTIME_VM_STATE_EXISTING: &str = "existing";
pub const POD_RUNTIME_VM_STATE_RECEIVE_MIGRATION: &str = "receive-migration";
/// Monotonic operation generation pinning an ephemeral one-shot Cloud
/// Hypervisor live-migration mTLS session (`CODEWIRE_VM_STATE=receive-migration`,
/// #8023). Must be `>= 1`.
pub const POD_RUNTIME_MIGRATION_GENERATION_ENV: &str = "CODEWIRE_VM_MIGRATION_GENERATION";
/// Optional TCP port override for the ephemeral one-shot mTLS live-migration
/// listener inside a `receive-migration` Pod (defaults to
/// [`POD_RUNTIME_MIGRATION_PORT`]).
pub const POD_RUNTIME_MIGRATION_PORT_ENV: &str = "CODEWIRE_VM_MIGRATION_PORT";
/// Optional lowercase 64-hex SHA-256 fingerprint of the expected peer leaf
/// certificate for an ephemeral one-shot live-migration mTLS session (#8023).
pub const POD_RUNTIME_MIGRATION_PEER_CERT_SHA256_ENV: &str =
    "CODEWIRE_VM_MIGRATION_PEER_CERT_SHA256";
/// Default Pod TCP port for the ephemeral one-shot mTLS live-migration tunnel
/// between `standard` runtime Pods (#8023). Never exposes plaintext Cloud
/// Hypervisor migration traffic.
pub const POD_RUNTIME_MIGRATION_PORT: u16 = 7786;
/// Default mount directory for ephemeral per-operation live-migration mTLS
/// credentials (`ca.crt`, `tls.crt`, `tls.key`) inside `pod-runtime` (#8023).
pub const POD_RUNTIME_MIGRATION_TLS_MOUNT_PATH: &str = "/var/run/secrets/codewire/migration-tls";
/// How the guest's workload reaches the network (#5602): `guest-carried`, its
/// own network session with only the platform peers and its daemon's
/// self-check, or `broker`, hosted broker mode inside the VM. Fixed in the
/// Pod spec at creation; the runtime refuses any other value, and the binding
/// listener waives the self-check only for `broker`.
pub const POD_RUNTIME_EGRESS_MODE_ENV: &str = "CODEWIRE_VM_EGRESS_MODE";
pub const POD_RUNTIME_EGRESS_MODE_GUEST_CARRIED: &str = "guest-carried";
pub const POD_RUNTIME_EGRESS_MODE_BROKER: &str = "broker";
/// What the workspace container's first process is (#5638): `systemd`, `image`
/// for the image's own entrypoint, or `auto` for an arbitrary OCI image
/// pulled inside the VM (detects systemd from the unpacked lower root). Every
/// `standard` Pod carries it, and the runtime refuses any other value, a
/// missing or empty one included.
pub const POD_RUNTIME_WORKSPACE_INIT_ENV: &str = "CODEWIRE_WORKSPACE_INIT";
pub const POD_RUNTIME_WORKSPACE_INIT_SYSTEMD: &str = "systemd";
pub const POD_RUNTIME_WORKSPACE_INIT_IMAGE: &str = "image";
pub const POD_RUNTIME_WORKSPACE_INIT_AUTO: &str = "auto";
/// How a `standard` Pod obtains its workspace image lower root: `image-disk`
/// (the default when omitted: pre-built read-only image volume at `/image`) or
/// `oci-pull` (arbitrary OCI image pulled and unpacked inside a disposable
/// zero-secret KVM VM before booting the workspace VM).
pub const POD_RUNTIME_IMAGE_SOURCE_ENV: &str = "CODEWIRE_IMAGE_SOURCE";
pub const POD_RUNTIME_IMAGE_SOURCE_IMAGE_DISK: &str = "image-disk";
pub const POD_RUNTIME_IMAGE_SOURCE_OCI_PULL: &str = "oci-pull";
/// When `"true"` alongside `CODEWIRE_IMAGE_SOURCE=oci-pull` and
/// `CODEWIRE_VM_STATE=new`, `pod-runtime` runs only the isolated Phase 1
/// OCI pull+unpack VM to seal `image.raw` + `record.json`, flushes the
/// volume, and exits 0 without creating `state.raw` or booting Phase 2
/// (used by the Linstor thin-snapshot OCI image cache builder).
pub const POD_RUNTIME_OCI_PULL_ONLY_ENV: &str = "CODEWIRE_OCI_PULL_ONLY";
/// Optional literal `IPv4:port` of the in-cluster pull-through OCI mirror
/// (e.g. `10.44.0.50:5000`), passed only to `CODEWIRE_IMAGE_SOURCE=oci-pull`
/// `standard` Pods and used strictly for unauthenticated pulls from allowlisted
/// public registries over `cw-egress` (`StreamPurpose::ImagePull`).
pub const POD_RUNTIME_OCI_MIRROR_ADDR_ENV: &str = "CODEWIRE_OCI_MIRROR_ADDR";
/// The workspace image the VM's project names; its published disk is at
/// [`POD_RUNTIME_IMAGE_DISK_MOUNT_PATH`].
pub const POD_RUNTIME_WORKSPACE_IMAGE_ENV: &str = "CODEWIRE_WORKSPACE_IMAGE";
/// The published disk's id (64 lowercase hex) and build id (32), as its
/// `record.json` holds them.
pub const POD_RUNTIME_IMAGE_DISK_ID_ENV: &str = "CODEWIRE_IMAGE_DISK_ID";
pub const POD_RUNTIME_IMAGE_DISK_BUILD_ID_ENV: &str = "CODEWIRE_IMAGE_DISK_BUILD_ID";
/// The platform peers the guest's daemon may reach from the Pod's address:
/// comma-separated literal `IPv4:port` pairs, never a name.
pub const POD_RUNTIME_PLATFORM_PEERS_ENV: &str = "CODEWIRE_POD_PLATFORM_PEERS";
/// Explicit literal `IPv4:port` tailnet UDP peers bridged on Pod `:31000` (#6637).
pub const POD_RUNTIME_UDP_PEERS_ENV: &str = "CODEWIRE_POD_UDP_PEERS";
/// The hibernate restore generation orchestration expects this `standard` Pod
/// to restore once (`docs/dev/SANDBOX-SLEEP.md`, #6647). Unset on a cold boot.
pub const POD_RUNTIME_RESTORE_GENERATION_ENV: &str = "CODEWIRE_VM_RESTORE_GENERATION";
/// The digest of the `standard` runtime image rendered on this Pod (#6647),
/// recorded beside a hibernate memory image and checked before restore.
pub const POD_RUNTIME_IMAGE_DIGEST_ENV: &str = "CODEWIRE_STANDARD_RUNTIME_IMAGE_DIGEST";
/// The Sandbox's volume, which holds the VM's disks as files.
pub const POD_RUNTIME_STATE_MOUNT_PATH: &str = "/state";
/// Optional raw Block PVC device path (e.g. `/dev/codewire-workspace`) for
/// `standard` Pods using raw Block storage layout (#8023). When set,
/// `pod-runtime` boots Cloud Hypervisor in unified single-disk mode directly
/// over this block device without a `state.raw` wrapper file.
pub const POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV: &str = "CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE";
/// Default raw Block PVC device path inside `standard` Block Pods (#8023).
pub const POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_PATH: &str = "/dev/codewire-workspace";
/// The workspace image's published disk, an image volume mounted read-only.
pub const POD_RUNTIME_IMAGE_DISK_MOUNT_PATH: &str = "/image";
/// Selects the hosted daemon's binding mode: the URL of the dedicated
/// workspace-binding listener. A binding-mode Pod carries no environment
/// identity; it comes only from the bind response.
pub const WORKSPACE_BINDING_URL_ENV: &str = "CODEWIRE_WORKSPACE_BINDING_URL";
/// The public roots the workspace daemon verifies the binding listener's TLS
/// identity with: orchestration's internal CA, the single key `ca.crt` of the
/// sandbox-namespace ConfigMap `codewire-orchestration-internal-roots`,
/// mounted read-only into the workspace container of every Pod whose binding
/// URL is rendered.
pub const WORKSPACE_BINDING_TLS_ROOTS_MOUNT_PATH: &str =
    "/run/codewire-orchestration-internal-roots";
pub const WORKSPACE_BINDING_TLS_ROOTS_FILE: &str =
    "/run/codewire-orchestration-internal-roots/ca.crt";
/// The workspace Pod's own UID from the downward API. The daemon compares it
/// with the reviewed Pod UID in the bind response.
pub const WORKSPACE_POD_UID_ENV: &str = "CODEWIRE_POD_UID";
/// A confidential workspace's measured trust anchors (Program #2238 B2c).
/// Its workspace container carries them as env entries, which the measured
/// Kata policy pins exactly, so the init-data that Trustee authorizes commits
/// to them.
///
/// The binding listener's public roots: a PEM bundle. In a confidential
/// workspace the daemon trusts only these for 8087, never the mounted roots,
/// which the host supplies there.
pub const WORKSPACE_MEASURED_BINDING_ROOTS_ENV: &str = "CODEWIRE_MEASURED_BINDING_ROOTS";
/// The only environment a confidential workspace may bind as: the UUID its
/// init-data already measures as the storage key ID.
pub const WORKSPACE_MEASURED_ENVIRONMENT_ID_ENV: &str = "CODEWIRE_MEASURED_ENVIRONMENT_ID";
/// Prefix for per-boot attested confidential `WorkspaceBindingService` (:8087)
/// bearer tokens released by Trustee KBS strictly to an attested SEV-SNP guest.
/// Wire format: `cw-attested-v1.<environment_uuid>.<64-lowercase-hex-secret>`.
pub const CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX: &str = "cw-attested-v1.";
/// Length in bytes of the per-boot Trustee-released binding secret.
pub const CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES: usize = 32;

/// Formats a per-boot attested confidential binding bearer token from the
/// measured environment UUID and 32-byte secret released by Trustee KBS.
#[must_use]
pub fn format_confidential_attested_binding_token(
    environment_id: &str,
    secret: &[u8; CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES],
) -> String {
    let mut out = String::with_capacity(
        CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX.len()
            + environment_id.len()
            + 1
            + CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES * 2,
    );
    out.push_str(CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX);
    out.push_str(environment_id);
    out.push('.');
    for byte in secret {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parses a `cw-attested-v1.<environment_uuid>.<64-lowercase-hex-secret>`
/// bearer token. Returns `None` if the token does not match the exact attested
/// confidential token grammar.
#[must_use]
pub fn parse_confidential_attested_binding_token(
    token: &str,
) -> Option<(&str, [u8; CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES])> {
    let rest = token.strip_prefix(CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX)?;
    let (env_id, secret_hex) = rest.split_once('.')?;
    if !is_canonical_lowercase_uuid(env_id)
        || secret_hex.len() != CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES * 2
    {
        return None;
    }
    let mut secret = [0u8; CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES];
    let bytes = secret_hex.as_bytes();
    for (idx, slot) in secret.iter_mut().enumerate() {
        let hi = decode_lower_hex_nibble(bytes[idx * 2])?;
        let lo = decode_lower_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some((env_id, secret))
}

/// Returns the lowercase hex SHA-256 digest of a 32-byte attested binding
/// secret (stored in PostgreSQL; raw secret bytes are never persisted).
#[must_use]
pub fn confidential_attested_binding_secret_sha256_hex(
    secret: &[u8; CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES],
) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(secret);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn is_canonical_lowercase_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &byte) in bytes.iter().enumerate() {
        let expected_dash = matches!(idx, 8 | 13 | 18 | 23);
        if expected_dash {
            if byte != b'-' {
                return false;
            }
        } else if decode_lower_hex_nibble(byte).is_none() {
            return false;
        }
    }
    true
}
/// The largest measured roots bundle the daemon accepts.
pub const WORKSPACE_MEASURED_BINDING_ROOTS_MAX_BYTES: usize = 64 * 1024;
/// Owner-only (0700) daemon state directory under the Pod's `/codewire/run`.
pub const HOSTED_DAEMON_STATE_DIRECTORY: &str = "/codewire/run/daemon";
/// The daemon's local Unix socket for `cw network connect` (#3350): a
/// process in the workspace asks for one TCP stream to another member of the
/// environment's Mesh network. It lives in the owner-only state directory.
pub const HOSTED_DAEMON_MESH_SOCKET: &str = "/codewire/run/daemon/mesh.sock";
/// The daemon's sandbox identity socket (`docs/dev/SANDBOX-IDENTITY.md`, "In
/// the Sandbox"): `GET /token?resource=URI` answers a token for that
/// audience. Mode 0600, and SSH socket forwards refuse it.
pub const HOSTED_DAEMON_IDENTITY_SOCKET: &str = "/codewire/run/identity.sock";
/// The host-proxied Codewire API socket inside a hosted `standard` Sandbox
/// (#6978, `docs/dev/SANDBOX-API-AUTH.md`): guest `cw` and SDKs speak plain
/// HTTP/2 (`h2c`) Connect/gRPC here; guest PID 1 splices to host `vsock:7785`,
/// where `pod-runtime` injects the short-lived `cwsb_` token outside the VM.
/// Mode 0600, bind-mounted read-only under `/codewire/run`, and SSH socket
/// forwards refuse it.
pub const HOSTED_API_PROXY_SOCKET: &str = "/codewire/run/cw-api.sock";
/// Read-only local context path served directly by host `pod-runtime` on
/// [`HOSTED_API_PROXY_SOCKET`], returning `{ environment_id, org_id,
/// server_url, capabilities }`.
pub const SANDBOX_API_SELF_PATH: &str = "/_codewire/sandbox/self";
/// The directory of the sandbox identity token files, `NAME.jwt`, 0700 on
/// the Pod's memory-backed `/codewire/run` (`docs/dev/SANDBOX-IDENTITY.md`,
/// "In the Sandbox", Files).
pub const HOSTED_DAEMON_IDENTITY_FILES_DIRECTORY: &str = "/codewire/run/identity";
/// Atomic POSIX shell snippet of the sandbox's managed projected environment
/// variables (`export KEY='...'` / `unset KEY`), mode 0600, owned by the
/// sandbox user on tmpfs `/codewire/run` (#7833).
pub const HOSTED_DAEMON_ENV_FILE: &str = "/codewire/run/env.sh";
/// The longest `resource` an identity token request names, in bytes: the
/// daemon refuses a longer one, and orchestration's body limit for the
/// method fits one this long.
pub const IDENTITY_RESOURCE_MAX_BYTES: usize = 1024;

/// The one request line on [`HOSTED_DAEMON_MESH_SOCKET`]:
/// `CWMESHCONNECT1 <node> <port>\n`. The daemon answers `OK\n` and then
/// carries the stream, or `ERR <reason>\n` and closes.
pub const MESH_CONNECT_PREFIX: &str = "CWMESHCONNECT1";

/// The longest request or answer line on [`HOSTED_DAEMON_MESH_SOCKET`].
pub const MESH_CONNECT_MAX_LINE: usize = 128;

/// A Mesh node name a connect request may name: 1 to 63 letters, digits,
/// `.`, `_` or `-`, starting with a letter or digit.
pub fn valid_mesh_node_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// The request line for one stream to `port` on `node`.
pub fn mesh_connect_request(node: &str, port: u16) -> Option<String> {
    (valid_mesh_node_name(node) && port > 0)
        .then(|| format!("{MESH_CONNECT_PREFIX} {node} {port}\n"))
}

/// The node and port of one request line, without its newline.
pub fn parse_mesh_connect_request(line: &str) -> Option<(&str, u16)> {
    let mut parts = line.split(' ');
    let (Some(MESH_CONNECT_PREFIX), Some(node), Some(port), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let port = port.parse::<u16>().ok().filter(|port| *port > 0)?;
    valid_mesh_node_name(node).then_some((node, port))
}

/// Local readiness marker: the daemon process is up and its binding loop
/// runs. It never depends on binding, because orchestration binds a Pod only
/// after the Pod is Ready.
pub const HOSTED_DAEMON_READY_FILE: &str = "/codewire/run/daemon/ready";
/// Owner-read-only (0400) copy of a bound daemon's credential, read by the
/// fixed-purpose hosted exec instead of its inherited environment.
pub const HOSTED_DAEMON_CREDENTIAL_FILE: &str = "/codewire/run/daemon/credential";
/// Root-owned read-only mount holding the restored Pod's settings for a
/// `standard` Sandbox after hibernate (`docs/dev/SANDBOX-SLEEP.md`, "After a
/// restore", #6647). Mounted `ro,nosuid,nodev,noexec` so the workspace
/// container can never forge, tamper with, or obstruct it.
pub const HOSTED_DAEMON_RESTORE_SETTINGS_MOUNT_PATH: &str = "/run/codewire-hosted/restore";
/// Container-side read-only mount holding the guest-init root-exec relay
/// socket on hosted `standard` microVMs.
pub const HOSTED_ROOT_EXEC_MOUNT_PATH: &str = "/run/codewire-hosted/root-exec";
/// Container-side Unix socket path for opt-in `user="root"` command execution
/// on hosted `standard` microVMs. Owned by the workspace user (`0600`) and
/// authenticated by a per-boot token handed only to `cw __hosted-daemon` via
/// [`HOSTED_ROOT_EXEC_TOKEN_FD`].
pub const HOSTED_ROOT_EXEC_SOCKET_PATH: &str = "/run/codewire-hosted/root-exec/exec.sock";
/// Environment variable naming the inherited descriptor carrying the per-boot
/// root-exec authentication token for `cw __hosted-daemon`.
pub const HOSTED_ROOT_EXEC_TOKEN_FD_ENV: &str = "CODEWIRE_HOSTED_ROOT_EXEC_TOKEN_FD";
/// Environment variable set to `"1"` by guest PID 1 for `cw __hosted-daemon`
/// on non-confidential hosted `standard` microVMs where KVM and empty-netns
/// vsock egress form the hardware isolation boundary, enabling default root
/// execution with bounded [`WORKLOAD_ROOT_CAPABILITIES`] via the root-exec
/// relay. Never set on confidential SEV-SNP VMs or `allow_root = false`
/// containers.
pub const HOSTED_ROOT_EXEC_DEFAULT_ROOT_ENV: &str = "CODEWIRE_HOSTED_ROOT_EXEC_DEFAULT_ROOT";
/// Inherited descriptor number carrying the per-boot root-exec token to
/// `cw __hosted-daemon` (read and closed before runtime start).
pub const HOSTED_ROOT_EXEC_TOKEN_FD: i32 = 10;
/// Written atomically (0400) by guest PID 1 inside
/// [`HOSTED_DAEMON_RESTORE_SETTINGS_MOUNT_PATH`] before thawing a restored
/// `standard` Sandbox (#6647): carries the new Pod's `restore_generation` and
/// environment map (`CODEWIRE_POD_UID`, platform peers) so the restored daemon
/// re-binds as the new Pod before serving.
pub const HOSTED_DAEMON_RESTORE_SETTINGS_FILE: &str = "/run/codewire-hosted/restore/settings.json";
/// Environment variable delivering the control-plane Ed25519 public verifying
/// key (64 hex chars) into a hosted guest's immutable boot settings so
/// `cw-daemon` can verify signed inline workspace bindings carried over
/// `HostedMessage::Tokens` (#8109).
pub const INLINE_BINDING_PUBKEY_ENV: &str = "CODEWIRE_INLINE_BINDING_PUBKEY";
/// Environment variable set to `"true"` in immutable boot settings when a
/// `metal-v2` warm standby pre-boots `systemd` + unbound `cw-daemon` before
/// tenant claim (`preboot_without_tokens = true`, #8109).
pub const PREBOOT_STANDBY_ENV: &str = "CODEWIRE_PREBOOT_STANDBY";
/// File name written atomically by guest PID 1 beside the binding token inside
/// [`WORKSPACE_BINDING_TOKEN_MOUNT_PATH`] when `HostedMessage::Tokens` carries
/// a signed inline workspace binding (#8109).
pub const INLINE_BINDING_FILE_NAME: &str = "inline-binding.json";
/// File name written atomically by `cw-daemon` inside `/codewire/run/daemon/`
/// after verifying and installing a signed inline workspace binding so guest
/// PID 1 can return `TokensAck` (including the daemon's SSH host public key)
/// over `HostedMessage::Tokens` (#8109).
pub const INLINE_BIND_ACK_FILE_NAME: &str = "inline-bind-ack.json";
/// In-VM Unix domain socket name inside `/codewire/run/daemon/` over which
/// guest PID 1 pushes `SignedInlineBinding` + binding token directly to
/// `cw-daemon` and receives `InlineBindAckFile` back without tmpfs polling
/// (#8109).
pub const INLINE_BIND_SOCKET_NAME: &str = "inline-bind.sock";
/// Workspace access is ready: the daemon is bound, its SSH server listens on
/// [`WORKSPACE_SSH_PORT`] and its host key is recorded. Tailnet comes up
/// after, asynchronously, and is not part of this marker.
pub const HOSTED_DAEMON_ACCESS_READY_FILE: &str = "/codewire/run/daemon/access-ready";
/// The bound daemon's SSH listener in the workspace Pod. Only orchestration
/// (its SSH proxy and setup health check) may reach it.
pub const WORKSPACE_SSH_PORT: u16 = 2222;
/// The hosted workspace daemon's gRPC listener in the workspace Pod. Only
/// orchestration reaches it; never published as a preview or application port.
pub const WORKSPACE_DAEMON_PORT: u16 = 7777;
/// The user orchestration's own access check logs in as on
/// [`WORKSPACE_SSH_PORT`] whenever it reconciles a Sandbox's runtime. Its
/// login is not use for idle stop (#3384).
pub const WORKSPACE_ACCESS_PROBE_USER: &str = "codewire-access-probe";
/// The environment desktop's VNC listener on the workload's loopback
/// (`docs/dev/SANDBOX-DESKTOP.md`). It asks for no password, so the only ways
/// to it are the two that admit a viewer: an SSH local forward and
/// orchestration's desktop stream, both through `ForwardTcp`. It is therefore
/// not one of the [`PLATFORM_WORKLOAD_LISTENERS`], which forwarding refuses.
/// Every path that publishes a guest port, or serves a published one, refuses
/// this port instead, whether or not a desktop runs.
pub const DESKTOP_VNC_PORT: u16 = 5901;
/// What a refusal to publish or serve [`DESKTOP_VNC_PORT`] says: the command
/// that shows the desktop, and the forward a viewer of one's own uses.
pub const DESKTOP_VNC_PORT_REFUSAL: &str = "port 5901 is reserved for this environment's desktop and is never published; \
     `cw desktop` shows it, or reach it with an SSH local forward";
/// The port the image's Chromium listens on, on the workload's loopback, when
/// a launch turns its remote debugging on (`docs/dev/SANDBOX-DESKTOP.md`,
/// "The browser"). The debugging protocol has no authentication: whatever
/// reaches the port drives that browser and reads its sessions. Like
/// [`DESKTOP_VNC_PORT`] it is no platform listener, so an SSH forward
/// reaches it, and no path publishes or serves it.
pub const BROWSER_DEBUG_PORT: u16 = 9222;
/// What a refusal to publish or serve [`BROWSER_DEBUG_PORT`] says.
pub const BROWSER_DEBUG_PORT_REFUSAL: &str = "port 9222 is reserved for the browser's remote debugging, which has no authentication, \
     and is never published; reach it with an SSH local forward";
/// The loopback SOCKS5 proxy port served by a Sandbox's userspace `tailscaled`
/// (`SPEC.md`, "A user's own tailnet", #5741). Publishing it as a preview would
/// expose the user's tailnet past Codewire's controls.
pub const TAILSCALE_SOCKS5_PROXY_PORT: u16 = 1055;
/// What a refusal to publish or serve [`TAILSCALE_SOCKS5_PROXY_PORT`] says.
pub const TAILSCALE_SOCKS5_PROXY_PORT_REFUSAL: &str = "port 1055 is reserved for the userspace Tailscale SOCKS5 proxy and is never published; \
     use it from inside the Sandbox or reach it with an SSH local forward";
/// The loopback HTTP proxy port served by a Sandbox's userspace `tailscaled`
/// (`SPEC.md`, "A user's own tailnet", #5741).
pub const TAILSCALE_HTTP_PROXY_PORT: u16 = 1056;
/// What a refusal to publish or serve [`TAILSCALE_HTTP_PROXY_PORT`] says.
pub const TAILSCALE_HTTP_PROXY_PORT_REFUSAL: &str = "port 1056 is reserved for the userspace Tailscale HTTP proxy and is never published; \
     use it from inside the Sandbox or reach it with an SSH local forward";
/// The guest ports that are never published and never served when published
/// earlier, ascending.
pub const UNPUBLISHED_WORKLOAD_PORTS: [u16; 4] = [
    TAILSCALE_SOCKS5_PROXY_PORT,
    TAILSCALE_HTTP_PROXY_PORT,
    DESKTOP_VNC_PORT,
    BROWSER_DEBUG_PORT,
];

/// What a refusal to publish or serve guest port `port` says, when it is one
/// of the [`UNPUBLISHED_WORKLOAD_PORTS`]; `None` for every other port.
pub fn unpublished_port_refusal(port: u16) -> Option<&'static str> {
    match port {
        TAILSCALE_SOCKS5_PROXY_PORT => Some(TAILSCALE_SOCKS5_PROXY_PORT_REFUSAL),
        TAILSCALE_HTTP_PROXY_PORT => Some(TAILSCALE_HTTP_PROXY_PORT_REFUSAL),
        DESKTOP_VNC_PORT => Some(DESKTOP_VNC_PORT_REFUSAL),
        BROWSER_DEBUG_PORT => Some(BROWSER_DEBUG_PORT_REFUSAL),
        _ => None,
    }
}

/// A session's Codewire server inside a hosted sandbox (#5100): the
/// deployment's public origin from its binding. It names no identity and
/// authenticates nothing; `cw` uses it only after every server configured
/// another way, and only through [`sandbox_server_origin`].
pub const SANDBOX_SERVER_URL_ENV: &str = "CODEWIRE_SANDBOX_SERVER_URL";

/// `value` without a trailing `/` when it is an absolute `https` origin: a
/// lowercase host name, optionally with a port, and no userinfo, path, query
/// or fragment. Anything else is refused, never corrected, since anything in
/// the sandbox can set the variable.
pub fn sandbox_server_origin(value: &str) -> Option<&str> {
    let origin = value.strip_suffix('/').unwrap_or(value);
    let authority = origin.strip_prefix("https://")?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
        && !host.starts_with(['.', '-']);
    let port_ok = port.is_none_or(|port| {
        port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port > 0)
    });
    (host_ok && port_ok).then_some(origin)
}

/// The health diagnostic in which a bound daemon reports the saved project
/// defaults and Git author it wrote for its binding (#3684). Healthy, its
/// message names the binding's generation; setup skips its own write only then.
pub const WORKSPACE_DEFAULTS_DIAGNOSTIC: &str = "workspace_defaults";

/// A healthy [`WORKSPACE_DEFAULTS_DIAGNOSTIC`]'s message for `generation`.
pub fn workspace_defaults_message(generation: u64) -> String {
    format!("written for generation {generation}")
}

/// The generation in a healthy [`WORKSPACE_DEFAULTS_DIAGNOSTIC`]'s message.
pub fn workspace_defaults_generation(message: &str) -> Option<i64> {
    message
        .strip_prefix("written for generation ")?
        .parse()
        .ok()
}
/// The bound daemon's tailnet direct-UDP port in the workspace Pod: the
/// target of the environment's direct-UDP LoadBalancer, reachable from the
/// world only.
pub const WORKSPACE_TAILNET_UDP_PORT: u16 = 31000;
/// Extra roots the bound daemon trusts for the public coordinator, beside
/// the WebPKI roots: a PEM bundle mounted read-only only by a local cluster
/// whose coordinator edge has a cluster-owned authority. Dev and Production
/// never mount it. A present but malformed bundle fails closed.
pub const COORDINATOR_EXTRA_ROOTS_MOUNT_PATH: &str = "/run/codewire-coordinator-extra-roots";
pub const COORDINATOR_EXTRA_ROOTS_FILE: &str = "/run/codewire-coordinator-extra-roots/ca.crt";
/// The only ConfigMap that may supply those extra roots, and only where
/// orchestration is configured to mount it (`SANDBOX_COORDINATOR_EXTRA_ROOTS`,
/// a local cluster). Dev and Production never mount it.
pub const COORDINATOR_EXTRA_ROOTS_CONFIGMAP: &str = "codewire-coordinator-extra-roots";
/// Server-side long-poll requested by an unbound daemon; the listener clamps
/// it to its own maximum.
pub const WORKSPACE_BINDING_WAIT_SECONDS: u32 = 20;
pub const DAEMON_PROTOCOL_VERSION: u32 = 1;
pub const DAEMON_MINIMUM_PROTOCOL_VERSION: u32 = 1;
pub const DAEMON_CAPABILITY_EXEC: &str = "exec.v1";
pub const DAEMON_CAPABILITY_PTY: &str = "pty.v1";
pub const DAEMON_CAPABILITY_FILES: &str = "files.v1";
pub const DAEMON_CAPABILITY_HEALTH: &str = "health.v1";
pub const DAEMON_CAPABILITY_SESSIONS: &str = "sessions.v1";
pub const DAEMON_CAPABILITY_ATTACH: &str = "attach.v1";
pub const DAEMON_CAPABILITY_SESSION_INPUT: &str = "session_input.v1";
pub const DAEMON_CAPABILITY_SESSION_METADATA: &str = "session_metadata.v1";
/// A launch may set `end_after_detached_seconds`: the session ends once no
/// client has been attached for that long. An older daemon would ignore the
/// field and keep the session forever, so a launch that sets it requires this.
pub const DAEMON_CAPABILITY_SESSION_END_AFTER_DETACHED: &str = "session_end_after_detached.v1";
/// The longest `end_after_detached_seconds` a launch may set: 7 days. A
/// session meant to outlive that is a durable session, launched without it.
pub const SESSION_END_AFTER_DETACHED_MAX_SECONDS: u32 = 7 * 24 * 60 * 60;
/// File operations act as the workload user: files they create belong to
/// that user and access is checked as theirs, also where the daemon itself
/// runs as root, as a local VM's guest daemon does (#3025).
pub const DAEMON_CAPABILITY_WORKLOAD_FILES: &str = "files.workload_user.v1";
/// `ForwardTcp` connects to a loopback address inside the workload's network
/// namespace as the workload user, for SSH port forwarding served outside it
/// (#3025).
pub const DAEMON_CAPABILITY_FORWARD_TCP: &str = "forward.workload_loopback.v1";
/// `ForwardUnix` connects to a Unix socket in the workload as the workload
/// user, for an SSH server outside it such as a local VM's supervisor
/// (#5608). A local VM's daemon makes the connection from a workload process.
pub const DAEMON_CAPABILITY_FORWARD_UNIX: &str = "forward.workload_unix.v1";
/// `StartDesktop`, `GetDesktop` and `StopDesktop`: the environment's
/// graphical desktop (`docs/dev/SANDBOX-DESKTOP.md`). The daemon has it
/// whatever image the environment runs; an image without a desktop is the
/// `unavailable` state, so a client can tell the two apart.
pub const DAEMON_CAPABILITY_DESKTOP_VNC: &str = "desktop.vnc.v1";
/// The durable session the desktop runs as. No other session may take the
/// name, and stopping this one stops the desktop.
pub const DESKTOP_SESSION_NAME: &str = "codewire-desktop";
/// The desktop's X display.
pub const DESKTOP_DISPLAY: &str = ":1";
/// `StartBrowser`, `GetBrowser` and `StopBrowser`: the environment's managed
/// Chromium browser (`docs/dev/SANDBOX-BROWSER.md`). The daemon has it
/// whatever image the environment runs; an image without Chromium is the
/// `unavailable` state.
pub const DAEMON_CAPABILITY_BROWSER_CDP: &str = "browser.cdp.v1";
/// The durable session the managed browser runs as. No other session may take
/// the name, and stopping this one stops the browser.
pub const BROWSER_SESSION_NAME: &str = "codewire-browser";
pub const SESSION_INPUT_MAX_BYTES: usize = 64 * 1024;
pub const SESSION_INPUT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub const DAEMON_CAPABILITY_CREDENTIAL_BRIDGE: &str = "credential_bridge.v1";
// Version4 uses the current complete recipient-sealed projection bundle. Old
// single-ciphertext peers fail admission instead of discovering it at launch.
pub const CREDENTIAL_BRIDGE_PROTOCOL_VERSION: u32 = 4;
pub const CREDENTIAL_BRIDGE_LOOPBACK_PORT: u16 = 38_081;

/// The TCP listeners the platform itself runs inside a workload, by port.
pub type PlatformListeners = std::collections::BTreeMap<u16, &'static str>;

/// The platform's fixed TCP listeners inside every workload, each with the
/// constant its component binds: the credential bridge's loopback ingress
/// ([`CREDENTIAL_BRIDGE_LOOPBACK_PORT`]) and the daemon's SSH server
/// ([`WORKSPACE_SSH_PORT`]). Docker in a workload listens on a Unix socket
/// only. Workload access never reaches these ports: SSH port forwarding
/// refuses them, and the tailnet never serves them as application ports. The
/// credential bridge answers provider requests with the creator's
/// credentials injected, so a forward to it would carry that authority off
/// the workload, for example to the localhost of a machine running VS Code,
/// which forwards every listening port it sees (#3068).
pub const PLATFORM_WORKLOAD_LISTENERS: [(u16, &str); 2] = [
    (CREDENTIAL_BRIDGE_LOOPBACK_PORT, "the credential bridge"),
    (WORKSPACE_SSH_PORT, "the workspace SSH server"),
];

/// The platform's TCP listeners in a workload whose daemon serves its gRPC
/// API on `daemon_port`, a per-placement setting: the fixed ones in
/// [`PLATFORM_WORKLOAD_LISTENERS`] plus the daemon itself.
pub fn platform_listeners(daemon_port: Option<u16>) -> PlatformListeners {
    PLATFORM_WORKLOAD_LISTENERS
        .into_iter()
        .chain(daemon_port.map(|port| (port, "the workspace daemon")))
        .collect()
}

/// What refuses `port` as a preview or application port when it belongs to a
/// platform listener in a hosted workload ([`PLATFORM_WORKLOAD_LISTENERS`]
/// plus [`WORKSPACE_DAEMON_PORT`]).
pub fn hosted_platform_listener_refusal(port: u16) -> Option<String> {
    platform_listeners(Some(WORKSPACE_DAEMON_PORT))
        .get(&port)
        .map(|listener| format!("port {port} is {listener}, which belongs to the platform"))
}
/// The whole body a request carries in one `CredentialBridgeRequest`. A
/// streamed request body (see [`CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM`])
/// is sent in chunks under credit instead.
pub const CREDENTIAL_BRIDGE_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// The largest streamed request body admitted on multimodal LLM API routes
/// (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`).
/// Bodies above [`CREDENTIAL_BRIDGE_MAX_REQUEST_BYTES`] stream in
/// [`CREDENTIAL_BRIDGE_MAX_BODY_CHUNK_BYTES`] frames under credit so neither
/// side buffers more than one window in flight.
pub const CREDENTIAL_BRIDGE_MAX_LLM_REQUEST_BYTES: usize = 32 * 1024 * 1024;
/// The cumulative response body a guest accepts for a request whose body was
/// not streamed. A streamed request's response has no size limit.
pub const CREDENTIAL_BRIDGE_MAX_RESPONSE_BYTES: usize = 256 * 1024 * 1024;
/// The request body frames a host lets a guest send ahead of its consumer:
/// with [`CREDENTIAL_BRIDGE_MAX_BODY_CHUNK_BYTES`] per frame, at most 1 MiB.
pub const CREDENTIAL_BRIDGE_REQUEST_BODY_WINDOW_FRAMES: u32 = 16;
/// While a streamed request's body, or its response body, flows, either side
/// fails the request after this long with no bytes.
pub const CREDENTIAL_BRIDGE_BODY_IDLE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(60);
/// After a streamed request's body is complete, how long the host waits for the
/// first response byte. GitHub can be silent while it indexes a large pack.
pub const CREDENTIAL_BRIDGE_STREAMED_FIRST_RESPONSE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10 * 60);
pub const CREDENTIAL_BRIDGE_MAX_BODY_CHUNK_BYTES: usize = 64 * 1024;
/// The upgraded-stream bytes either side of a front-door session lets its
/// peer send ahead of what it has written out (#3999): one stalled WebSocket
/// holds at most this much, and never the session's other requests.
pub const CREDENTIAL_BRIDGE_STREAM_WINDOW_BYTES: u32 = 256 * 1024;
pub const CREDENTIAL_BRIDGE_MAX_HEADERS: usize = 64;
pub const CREDENTIAL_BRIDGE_MAX_HEADER_NAME_BYTES: usize = 128;
pub const CREDENTIAL_BRIDGE_MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
pub const CREDENTIAL_BRIDGE_MAX_HEADER_BYTES: usize = 64 * 1024;
pub const CREDENTIAL_BRIDGE_MAX_IN_FLIGHT: usize = 16;
/// Response header on the broker's admitted `CredentialBridge` stream: one
/// value per optional operation this broker serves. The relay copies the
/// known values into the daemon's `CredentialBridgeOpen.capabilities`.
pub const CREDENTIAL_BRIDGE_CAPABILITIES_HEADER: &str = "x-codewire-credential-bridge-capabilities";
/// Response header on the broker's admitted `CredentialBridge` stream: the
/// epoch's verified identity expiry, in decimal Unix seconds. The broker ends
/// the epoch then. The relay uses it only to schedule and check the next
/// epoch's admission before this one ends.
pub const CREDENTIAL_BRIDGE_EXPIRES_AT_HEADER: &str = "x-codewire-credential-bridge-expires-at";
/// Response header on the broker's admitted `CredentialBridge` stream: the
/// epoch's front-door handle (#4001), 32 random bytes as binary metadata. A
/// `FrontDoorBridge` stream presents it, with the same relay and workspace
/// authorization, to join that epoch. It grants nothing alone, lives only as
/// long as its epoch, and the relay never passes it to the daemon or guest.
pub const CREDENTIAL_BRIDGE_EPOCH_HANDLE_HEADER: &str = "x-codewire-credential-bridge-epoch-bin";
/// Trailer on the broker's PermissionDenied for a `CredentialBridge` stream it
/// refused for a named reason (#6406): one `CredentialBridgeRefusal` value in
/// decimal. The relay passes it to the daemon in `CredentialBridgeEpochRefused`
/// and reads nothing else from it; a value the daemon doesn't know, or none,
/// is a plain denial.
pub const CREDENTIAL_BRIDGE_REFUSAL_HEADER: &str = "x-codewire-credential-bridge-refusal";
/// Request header on the relay's `CredentialBridge` stream: whether the
/// epoch's Pod is intercepted (#4001), exactly `true` or `false`, as its
/// first bind stored it. The credential service lets front-door sessions join
/// the epoch, and delivers only placeholder logins on it, exactly when it is
/// `true`, and refuses the epoch when it is repeated or anything else. A
/// missing value reads as `false` while the service's hosted placeholders are
/// off, so a relay older than this header keeps working through a rollout,
/// and refuses the epoch while they are on. Only the relay's own admission
/// path reads it.
pub const CREDENTIAL_BRIDGE_INTERCEPTED_HEADER: &str = "x-codewire-credential-bridge-intercepted";
/// Response header on the broker's admitted `CredentialBridge` stream of an
/// intercepted epoch (#4001): the placeholders the Sandbox projects, exactly
/// one value of comma-separated `slot=placeholder` entries, empty for none.
/// It is sent exactly when the request's [`CREDENTIAL_BRIDGE_INTERCEPTED_HEADER`]
/// is `true`. The relay reads it from its own admission response alone, copies
/// it into the daemon's `CredentialBridgeOpen.placeholders`, and never logs or
/// forwards the header itself.
pub const CREDENTIAL_BRIDGE_PLACEHOLDERS_HEADER: &str = "x-codewire-credential-bridge-placeholders";
/// Response header on the broker's admitted `CredentialBridge` stream of an
/// intercepted epoch (#5967): prost-encoded `CredentialBridgeOpen` carrying only
/// `registry_credentials` (hosts, non-secret username, static `cwp1_`
/// placeholder). The relay copies them into `CredentialBridgeOpen.registry_credentials`
/// for the guest daemon's `~/.docker/config.json` and `docker-credential-codewire`
/// helper and never logs or forwards the header itself.
pub const CREDENTIAL_BRIDGE_REGISTRY_CREDENTIALS_HEADER: &str =
    "x-codewire-credential-bridge-registry-credentials-bin";
/// Maximum decoded byte size of [`CREDENTIAL_BRIDGE_REGISTRY_CREDENTIALS_HEADER`].
pub const CREDENTIAL_BRIDGE_MAX_REGISTRY_HEADER_BYTES: usize = 16 * 1024;
/// Response header on the broker's admitted `CredentialBridge` stream of an
/// intercepted epoch (#5043): prost-encoded `CredentialBridgeOpen` carrying only
/// `bound_credentials` (hosts, presentation, optional env_var/username/prefix,
/// and per-environment `cwp1_` placeholder). The relay copies them into
/// `CredentialBridgeOpen.bound_credentials` for the guest daemon and never logs
/// or forwards the header itself.
pub const CREDENTIAL_BRIDGE_BOUND_CREDENTIALS_HEADER: &str =
    "x-codewire-credential-bridge-bound-credentials-bin";
/// Maximum decoded byte size of [`CREDENTIAL_BRIDGE_BOUND_CREDENTIALS_HEADER`].
pub const CREDENTIAL_BRIDGE_MAX_BOUND_HEADER_BYTES: usize = 16 * 1024;
/// Response header on the broker's admitted `CredentialBridge` stream: the
/// canonical encoded `ManagedCredentialClients` for this epoch (#6736). The
/// relay copies it into `CredentialBridgeOpen.managed_credential_clients` so
/// the running daemon hot-syncs managed clients, login writers, and SSH ingress
/// when a bound personal profile is edited without restarting the sandbox.
pub const CREDENTIAL_BRIDGE_MANAGED_CLIENTS_HEADER: &str =
    "x-codewire-credential-bridge-managed-clients";
/// Response header on the broker's admitted `CredentialBridge` stream: the
/// lowercase hex-encoded 32-byte projection selection SHA-256 digest for this
/// epoch (#6736). The relay copies the decoded 32 bytes into
/// `CredentialBridgeOpen.projection_selection_sha256` so subsequent launches
/// inside the running daemon project secrets against the updated profile
/// revision without restarting the sandbox.
pub const CREDENTIAL_BRIDGE_SELECTION_SHA256_HEADER: &str =
    "x-codewire-credential-bridge-selection-sha256";
/// Request header sent by orchestration's credential relay when opening a
/// `CredentialBridge` or `FrontDoorBridge` for a host-placed environment
/// (`environments.runtime_backend = 'host'`, #3609 slice 3b). Mutually
/// exclusive with the workspace Pod authorization header; must be paired with
/// [`CREDENTIAL_BRIDGE_HOST_ID_HEADER`],
/// [`CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER`],
/// [`CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER`] and
/// [`CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER`].
pub const CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER: &str = "x-codewire-host-environment-id";
/// Request header naming the enrolled host (`hosts.id`) running the
/// host-placed environment (#3609 slice 3b).
pub const CREDENTIAL_BRIDGE_HOST_ID_HEADER: &str = "x-codewire-host-id";
/// Request header naming the host-placed environment's current operation
/// generation (`environments.environment_operation_generation`, #3609 slice
/// 3b).
pub const CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER: &str = "x-codewire-host-generation";
/// Request header naming the local VM's runtime environment UUID on the host
/// (`host_environments.local_environment_id`, #3609 slice 3b) for Ready/Open
/// and AEAD sealing coordinates.
pub const CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER: &str =
    "x-codewire-host-vm-environment-id";
/// Request header naming the local VM's boot generation on the host
/// (`host_environments.generation`, #3609 slice 3b) for Ready/Open and AEAD
/// sealing coordinates.
pub const CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER: &str = "x-codewire-host-vm-generation";
/// Request header sent by orchestration's authenticated credential relay to
/// `cw-daemon` when opening a hosted credential bridge epoch on `metal-v2`
/// (where no Kubernetes projected ServiceAccount token file exists).
pub const CREDENTIAL_BRIDGE_RELAY_ATTESTED_HEADER: &str =
    "x-codewire-credential-bridge-relay-attested";
/// Request header sent by orchestration's credential relay when opening a
/// `CredentialBridge`, `FrontDoorBridge`, or `SignInterceptionLeaves` call for
/// a `metal-v2` VM (`sandbox_workspace_bindings.namespace = 'metal-v2'`).
/// Mutually exclusive with both the Kubernetes workspace Pod authorization
/// header and the host-placed environment headers; must be paired with
/// [`CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER`] and
/// [`CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER`].
pub const CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER: &str = "x-codewire-metal-environment-id";
/// Request header naming the bound `metal-v2` VM's `pod_uid`
/// (`sandbox_workspace_bindings.pod_uid`).
pub const CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER: &str = "x-codewire-metal-pod-uid";
/// Request header naming the `metal-v2` environment's current operation
/// generation (`environments.environment_operation_generation`).
pub const CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER: &str = "x-codewire-metal-generation";
/// Bytes in a front-door epoch handle.
pub const CREDENTIAL_BRIDGE_EPOCH_HANDLE_BYTES: usize = 32;
/// The broker serves `CodexLoginRequest` on this epoch. A daemon sends that
/// frame only when its epoch's Open lists this value: an older broker or
/// relay ends the epoch on an unknown frame.
pub const CREDENTIAL_BRIDGE_CAPABILITY_CODEX_LOGIN: &str = "codex-login";
/// The broker serves `ClaudeLoginRequest` on this epoch, under the same rule.
pub const CREDENTIAL_BRIDGE_CAPABILITY_CLAUDE_LOGIN: &str = "claude-login";
/// The broker serves `AntigravityLoginRequest` on this epoch (placeholder-only
/// login behind front-door interception; real Google tokens never leave the
/// broker).
pub const CREDENTIAL_BRIDGE_CAPABILITY_ANTIGRAVITY_LOGIN: &str = "antigravity-login";
/// The host accepts a GitHub Git request whose body streams in
/// `CredentialBridgeRequestBody` frames under `CredentialBridgeRequestCredit`,
/// with no request or response size limit. Without it a guest sends the whole
/// body in one request, at most [`CREDENTIAL_BRIDGE_MAX_REQUEST_BYTES`], and
/// accepts at most [`CREDENTIAL_BRIDGE_MAX_RESPONSE_BYTES`] back.
pub const CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM: &str = "request-body-stream";
/// Every optional operation a current host may list. Unknown values are
/// ignored by the relay; an Open is bounded to this many entries.
pub const CREDENTIAL_BRIDGE_KNOWN_CAPABILITIES: &[&str] = &[
    CREDENTIAL_BRIDGE_CAPABILITY_CODEX_LOGIN,
    CREDENTIAL_BRIDGE_CAPABILITY_CLAUDE_LOGIN,
    CREDENTIAL_BRIDGE_CAPABILITY_ANTIGRAVITY_LOGIN,
    CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM,
];
/// The session is a front door's: a TLS front door outside the environment
/// speaking the guest side of the bridge, whose requests carry their
/// `intercepted_host`. Nothing lists this yet.
pub const CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR: &str = "front-door.v1";
/// The session carries WebSocket upgrades and their byte streams. Nothing
/// lists this yet.
pub const CREDENTIAL_BRIDGE_CAPABILITY_WEBSOCKET: &str = "websocket.v1";
/// The host reports origins it learns from a provider's routing reply.
/// Nothing lists this yet.
pub const CREDENTIAL_BRIDGE_CAPABILITY_ROUTED_ORIGIN: &str = "routed-origin.v1";
/// Operations only a front-door session may list. Kept apart from
/// [`CREDENTIAL_BRIDGE_KNOWN_CAPABILITIES`], so the daemon client, which
/// forwards only known names, never offers one to a session that belongs to
/// an environment.
pub const CREDENTIAL_BRIDGE_FRONT_DOOR_CAPABILITIES: &[&str] = &[
    CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR,
    CREDENTIAL_BRIDGE_CAPABILITY_WEBSOCKET,
    CREDENTIAL_BRIDGE_CAPABILITY_ROUTED_ORIGIN,
];
/// What the platform's front-door entry serves a hosted or delegated session
/// (#4909, #8472): the platform lists exactly these when a relay joins, and a
/// local relay pins them in the front door's Open before it has joined. A join
/// admitting fewer is never used.
pub const CREDENTIAL_BRIDGE_DELEGATED_FRONT_DOOR_CAPABILITIES: &[&str] = &[
    CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR,
    CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM,
    CREDENTIAL_BRIDGE_CAPABILITY_WEBSOCKET,
];
pub const CREDENTIAL_BRIDGE_MAX_CAPABILITIES: usize = 8;
pub const CREDENTIAL_BRIDGE_MAX_CAPABILITY_BYTES: usize = 64;

/// A bounded, canonical capability name: lowercase ASCII letters, digits,
/// `-` and `.`. Shape only; a listed capability confers no authority.
pub fn valid_credential_bridge_capability(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= CREDENTIAL_BRIDGE_MAX_CAPABILITY_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-.".contains(&byte))
}
pub const CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES: usize =
    CREDENTIAL_BRIDGE_MAX_REQUEST_BYTES + CREDENTIAL_BRIDGE_MAX_HEADER_BYTES + 128 * 1024;
pub const DAEMON_CAPABILITIES: &[&str] = &[
    DAEMON_CAPABILITY_EXEC,
    DAEMON_CAPABILITY_PTY,
    DAEMON_CAPABILITY_FILES,
    DAEMON_CAPABILITY_HEALTH,
    DAEMON_CAPABILITY_SESSIONS,
    DAEMON_CAPABILITY_ATTACH,
    DAEMON_CAPABILITY_SESSION_INPUT,
    DAEMON_CAPABILITY_SESSION_METADATA,
    DAEMON_CAPABILITY_SESSION_END_AFTER_DETACHED,
    DAEMON_CAPABILITY_WORKLOAD_FILES,
    DAEMON_CAPABILITY_FORWARD_TCP,
    DAEMON_CAPABILITY_FORWARD_UNIX,
    DAEMON_CAPABILITY_DESKTOP_VNC,
    DAEMON_CAPABILITY_BROWSER_CDP,
];

pub const HOST_DAEMON_CAPABILITIES: &[&str] = &[
    DAEMON_CAPABILITY_HEALTH,
    DAEMON_CAPABILITY_SESSIONS,
    DAEMON_CAPABILITY_ATTACH,
    DAEMON_CAPABILITY_SESSION_INPUT,
    DAEMON_CAPABILITY_SESSION_METADATA,
    DAEMON_CAPABILITY_SESSION_END_AFTER_DETACHED,
];

/// Empty means unnamed. Named sessions use a bounded, shell-safe label.
pub fn valid_session_name(name: &str) -> bool {
    name.is_empty()
        || (name.len() <= 64
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
}

/// Material-free framing checks for the closed selected-key SSH transport.
pub mod ssh;

/// Canonical names-only framing for fixed-role native projection composition.
pub mod projection;

mod browser;
pub use browser::{
    BROWSER_DEFAULT_VIEWPORT_HEIGHT, BROWSER_DEFAULT_VIEWPORT_WIDTH, BROWSER_MAX_PROXY_SERVER_LEN,
    BROWSER_MAX_VIEWPORT_HEIGHT, BROWSER_MAX_VIEWPORT_WIDTH, BROWSER_MIN_VIEWPORT_HEIGHT,
    BROWSER_MIN_VIEWPORT_WIDTH, BrowserOptionError, extract_cdp_browser_ws_path,
    is_cdp_browser_ws_path, validate_browser_proxy_server, validate_browser_viewport,
    vetted_browser,
};
mod desktop;
pub use desktop::{DESKTOP_VIEWER_PASSWORD_LENGTH, is_desktop_viewer_password, vetted_desktop};
mod env_debug;
mod identity_debug;
mod login_debug;

mod placeholder_debug;

/// Validated credential for the private environment-daemon RPC boundary.
///
/// The token is deliberately not optional: every daemon transport, including
/// the private hosted TCP/ClusterIP adapter, must authenticate each RPC. Its
/// `Debug` representation never exposes credential bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DaemonAuthToken(String);

impl DaemonAuthToken {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidDaemonAuthToken> {
        let value = value.into();
        if value.is_empty() || !value.is_ascii() || value.trim() != value {
            return Err(InvalidDaemonAuthToken);
        }
        MetadataValue::<Ascii>::try_from(value.as_str()).map_err(|_| InvalidDaemonAuthToken)?;
        Ok(Self(value))
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for DaemonAuthToken {
    fn as_ref(&self) -> &str {
        self.expose_secret()
    }
}

impl fmt::Debug for DaemonAuthToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DaemonAuthToken([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidDaemonAuthToken;

impl fmt::Display for InvalidDaemonAuthToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("daemon auth token must be nonblank canonical ASCII metadata")
    }
}

impl std::error::Error for InvalidDaemonAuthToken {}

/// Neutral material-free credential bridge frames shared by native and
/// platform transports. The package deliberately carries no service authority.
pub mod codewire {
    pub mod bridge {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/codewire.bridge.v1.rs"));

            impl credential_bridge_guest_message::Payload {
                /// A front-door session's frame: an upgrade or one of its
                /// byte stream's frames. Nothing sends one yet, and every
                /// current reader treats one as an unknown frame, which is
                /// what an older peer decodes it as.
                pub fn is_front_door(&self) -> bool {
                    matches!(
                        self,
                        Self::Upgrade(_)
                            | Self::StreamData(_)
                            | Self::StreamCredit(_)
                            | Self::StreamClose(_)
                    )
                }
            }

            impl credential_bridge_host_message::Payload {
                /// A front-door session's frame: an accepted upgrade, one of
                /// its byte stream's frames, or an interception hint. Nothing
                /// sends one yet, and every current reader treats one as an
                /// unknown frame, which is what an older peer decodes it as.
                pub fn is_front_door(&self) -> bool {
                    matches!(
                        self,
                        Self::UpgradeAccepted(_)
                            | Self::StreamData(_)
                            | Self::StreamCredit(_)
                            | Self::StreamClose(_)
                            | Self::InterceptionHint(_)
                    )
                }
            }
        }
    }
}

pub mod daemon {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/daemon.v1.rs"));
    }
}

/// Private relay-initiated credential-broker transport. This service imports
/// the neutral material-free bridge frames but no daemon service authority.
pub mod broker {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/broker.v1.rs"));
    }
}

#[cfg(test)]
mod tests;

/// Closed private platform managed-agent framing; authority remains with the caller.
pub mod platform_managed;
/// Verified sealed-memfd launcher for retained guest `cw` binaries.
pub mod verified_guest_runtime;
