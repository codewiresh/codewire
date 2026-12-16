# Sandbox API Authentication (`cw-api.sock` & `Principal::Sandbox`)

Contract for authenticating `cw` and official Codewire SDKs from inside a hosted
`standard` Sandbox without placing any user credential or bearer token inside the
untrusted guest VM (#6978).

> **Status:** Phase 1 (Tier A `SelfRead` on hosted `standard` Sandboxes) is
> implemented and live on Dev and Production (`CODEWIRE_SANDBOX_API_AUTH_ENABLED=true`).
> Phase 2 (opt-in `sandbox:spawn` descendant-only Sandboxes, `#7192`) is
> implemented alongside Phase 1's fail-closed `SandboxPrincipal`. Phase 3
> (Local VM `/codewire/run/cw-api.sock` parity via the host supervisor over
> `vsock:7785`, `#7193`) is implemented for Linux Cloud Hypervisor local VMs
> (with guest relay and host supervisor listener shared across Linux and macOS;
> macOS VZ helper guest-to-host vsock bridging is tracked separately).

## Threat Model & Trust Boundaries

1. **No bearer token or user credential enters the guest VM.**
   - Inside a hosted `standard` Sandbox, `cw __hosted-daemon` and workload
     processes share UID 1000 (`codewire`). Any token held in guest memory or
     files is readable by untrusted guest code.
   - Therefore, the sandbox API bearer token (`cwsb_...`) is minted, cached, and
     injected **exclusively outside the microVM** inside host `cw __pod-runtime`.
   - Even full compromise of the guest VM or capture of a VM hibernate memory
     snapshot yields zero reusable API tokens.
2. **Hypervisor boundary (`vsock:7785`).**
   - Guest PID 1 (`codewire-vmm-guest-probe`, UID 0 outside the workspace
     container) listens on a Unix domain socket mounted into the workspace
     container at `/codewire/run/cw-api.sock` (`0600`, UID 1000).
   - Workspace container seccomp continues to block `AF_VSOCK`.
   - Guest PID 1 performs a dumb byte-splice to `HOSTED_API_PROXY_VSOCK_PORT`
     (`7785`) with bounded concurrency (`32` active streams) and idle timeout
     (`600s`). It parses no HTTP and holds no credentials.
   - `/codewire/run/cw-api.sock` is registered as a `PlatformSocket` in
     `codewire-daemon` so SSH Unix-socket forwarding refuses it.
3. **Host-side L7 HTTP/2 proxy (`cw __pod-runtime`).**
   - `cw __pod-runtime` terminates `h2c` from `vsock:7785` and acts as a strict
     L7 reverse proxy to `CODEWIRE_API_ADDR` (Envoy public gateway `:443`, TLS
     `h2`).
   - **Header hygiene:** Incoming `authorization`, `cookie`, `host`,
     `x-forwarded-*`, and `x-codewire-*` headers from the guest are stripped
     unconditionally before attaching `authorization: Bearer cwsb_...` and the
     canonical upstream `:authority`.
   - **Path allowlist:** Only `/codewire.v1.*` Connect/gRPC paths and the local
     read-only context endpoint `GET /_codewire/sandbox/self` are accepted. All
     other paths (`/`, `/oauth/*`, `/codewire.admin.v1.*`, etc.) are refused
     locally with `403 Forbidden` before contacting Envoy.
   - **Works under `locked` egress:** Traffic traverses `UDS -> vsock:7785 ->
     pod-runtime -> CODEWIRE_API_ADDR` without touching `cwegress0` or workload
     DNS.
4. **Fail-closed control-plane principal (`SandboxPrincipal`).**
   - A `cwsb_` token never authenticates as `AuthUser`, never grants `is_admin`,
     and never carries `OAuthBearerAuthority`.
   - `ConnectAuthLayer` inserts `SandboxPrincipal` into request extensions
     instead of `AuthUser` and enforces a closed `SandboxMethodAllowlist`. Any
     endpoint not explicitly opted in is refused with `403 permission_denied`
     before reaching handler logic, and any handler expecting `AuthUser` fails
     closed by type.
   - Every authenticated request re-verifies live database state:
     - `environments.state == 'running'`
     - `environments.environment_operation_generation` matches the token's generation
     - `sandbox_workspace_bindings` has an active row (`released_at IS NULL`) for
       `(environment_id, pod_uid)` — immediately revoking tokens from any stopped,
       restarted, or replaced Pod incarnation even within the 5-minute TTL
     - `organizations.suspended_at IS NULL` and `deletion_state = 'active'`
     - Creator user is still enabled (`users.enabled = true`, `users.suspended_at IS NULL`)
       and a member of `org_id` (`org_members`)
     - `CODEWIRE_SANDBOX_API_AUTH_ENABLED` is enabled (global kill switch)

## Token Minting & Format

- **Minting RPC:** `WorkspaceBindingService.IssueSandboxApiToken` on
  orchestration's internal binding listener (`8087`), gated by Kubernetes
  `TokenReview` (`codewire.internal.workspace-binding.v1`) + live Pod IP
  attestation (identical to `IssueIdentityToken`).
- **Format:** `cwsb_<base64url-payload>.<base64url-hmac-sha256>`, signed with a
  dedicated HKDF-derived key from orchestration's signing secret (domain
  separated from `peer_token` and internal HMAC keys).
- **Claims:** `v` (`1`), `env` (`environment_id`), `pod` (`pod_uid`), `org`
  (`org_id`), `usr` (`creator_user_id`), `gen` (`environment_operation_generation`),
  `cap` (capability bitmask: bit 0 = `SelfRead`, bit 1 = `MeshMessage`,
  bit 2 = `MeshCommand`, bit 3 = `Spawn`), `iat`, `exp` (clamped to `300s`).
- **Caching & refresh in `pod-runtime`:** Held in `Zeroizing<String>` host RAM
  only; proactively refreshed at half-life (`150s`), reactively refreshed once on
  upstream `401` / `UNAUTHENTICATED`. On stop/start or hibernate/restore into a
  new Pod, the previous Pod's binding is released (`released_at IS NOT NULL`)
  and the new `pod-runtime` starts with an empty cache and mints for its new
  `pod_uid`, immediately invalidating any prior Pod incarnation's token.

## Phase 1 Capabilities (`SelfRead`)

| RPC Method | Allowed Target | Refusal for Non-Self |
| --- | --- | --- |
| `/codewire.v1.EnvironmentService/GetEnvironment` | `self` (empty `org_id`/`environment_id`, or matching `self.org_id` + `self.environment_id`/name) | `403 permission_denied` |
| `/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus` | `self` only | `403 permission_denied` |
| `/codewire.v1.PortService/ListPorts` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentSessionService/LaunchSession` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentSessionService/ListSessions` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentSessionService/GetSession` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentSessionService/StopSession` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentSessionService/RestartSession` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentSessionService/SendSessionInput` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentSessionService/ReadSessionOutput` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentAgentService/GetEnvironmentAgentInfo` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentAgentService/ListEnvironmentAgents` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentAgentService/ReadEnvironmentAgent` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentAgentService/MutateEnvironmentAgent` | `self` only | `403 permission_denied` |
| `/codewire.v1.EnvironmentAgentService/ObserveEnvironmentAgent` | `self` only | `403 permission_denied` |
| All other `codewire.v1.*` / `codewire.admin.v1.*` RPCs | Refused | `403 permission_denied` |

### Self-VM Agent Sessions

Because an agent running inside a Sandbox already has code execution inside that
same VM, allowing `self`-scoped `EnvironmentSessionService` and
`EnvironmentAgentService` RPCs over `/codewire/run/cw-api.sock` grants zero new
cross-environment authority and injects zero user or LLM credentials into the
guest:

- Any newly launched agent or durable session runs inside the **same** microVM
  and automatically inherits the VM's already-bound LLM credential profile /
  external credential proxy (zero new secrets requested or exposed).
- Because the launch goes through the control plane (`EnvironmentAgentService` /
  `EnvironmentSessionService`), orchestration notifies `LiveService`
  (`SessionChanged`) and the new session immediately appears alongside the
  calling agent in the dashboard sidebar for that VM.
- `EnvironmentSessionService/AttachSession` (interactive bidirectional terminal
  attach) remains outside the sandbox allowlist; in-sandbox agents use detached
  launch (`--detach`), `cw msg` / `cw steer` / `cw interrupt` / `cw inbox`,
  `cw logs --session`, and `cw stop --session`.
- Any request targeting another `org_id` or `environment_id` is refused with
  `403 sandbox_permission_denied`.

Additionally, `pod-runtime` serves `GET /_codewire/sandbox/self` directly on
`/codewire/run/cw-api.sock` returning JSON
`{ "environment_id", "org_id", "server_url", "capabilities" }` from the live
mint grant (returning `503` if the Sandbox is not yet bound or disabled).

## Guest CLI Behaviour (`cw`)

- **Precedence:** Explicit `CODEWIRE_API_KEY` or saved login (`credentials.json`)
  takes precedence. Otherwise, if `/codewire/run/cw-api.sock` exists (and no
  conflicting `--server` / `CODEWIRE_SERVER_URL` is set), `cw` connects over
  `UnixConnectTransport` (`h2c`) with no `Authorization` header.
- **`cw whoami`:** Fetches `/_codewire/sandbox/self` and verifies live
  authentication via `GetEnvironment(self)`, displaying the sandbox identity,
  organization, server, and active capabilities (`self-read`) in text or JSON.
- **`cw info`:** Inside a sandbox with `/codewire/run/cw-api.sock`, `cw info`
  accepts an omitted `ENV` argument and defaults to the current sandbox.
- **`cw ports`:** Inside a sandbox with `/codewire/run/cw-api.sock`, `cw ports`
  accepts an omitted `ENV` argument (or explicit self ID/name) and lists the
  current sandbox's ports.
- **Self-VM sessions (`cw run`, `cw ls ENV`, `cw msg`, `cw steer`, `cw interrupt`,
  `cw inbox`, `cw logs --session`, `cw stop --session`, `cw restart --session`):**
  Inside a sandbox with `/codewire/run/cw-api.sock` (and no explicit `--local`),
  omitting `ENV` / `--in` or passing `self` / `$CW_ENVIRONMENT` / this sandbox's
  ID or name targets the current sandbox directly over `/codewire/run/cw-api.sock`
  without calling `ListOrganizations` or `ListEnvironments`.
- **Refused actions:** Calling sibling sandboxes (`cw info OTHER`, `cw run --in OTHER`),
  `cw ls` (org environment inventory), `cw api-keys create`, etc. returns a clear
  refusal naming the sandbox scope limit.

## Phase 3: Local VM Parity (`cw-api.sock` via Host Supervisor, #7193)

Local microVMs (`cw new --local`) expose the same `/codewire/run/cw-api.sock`
contract as hosted `standard` Sandboxes without requiring a cloud login or
placing any credential inside the guest VM.

### Architecture & Threat Model

1. **Zero credentials in the guest VM.**
   - No API key, OAuth token, supervisor socket, or `cwsb_` bearer token enters
     the local VM.
   - Guest PID 1 (`codewire-vmm-guest-probe`) binds `cw-api.sock` (`0600`,
     owned by the workspace user) inside the memory-backed tmpfs mounted
     read-only at `/codewire/run` (`rbind,ro,nosuid,nodev,noexec`). The
     workload cannot unlink, replace, or plant symlinks in `/codewire/run`.
   - `/codewire/run/cw-api.sock` sits under `/codewire`, which `codewire-daemon`
     refuses for SSH Unix-socket forwarding (`PlatformSocket` / platform
     directory guard).
   - Guest PID 1 performs a dumb byte-splice from `/codewire/run/cw-api.sock`
     to `VMADDR_CID_HOST:7785` (`HOSTED_API_PROXY_VSOCK_PORT`) with the same
     concurrency cap (`32`) and idle timeout (`600s`) as hosted Sandboxes.
2. **Hypervisor boundary (`vsock:7785`).**
   - On Linux Cloud Hypervisor, guest dials to `VMADDR_CID_HOST:7785` connect
     to the host-side hybrid-vsock Unix socket `<vsock_socket>_7785` (`0600`,
     owner-only) inside the VM's private `vsock/` directory.
   - On macOS Virtualization.framework (VZ), guest init and the host supervisor
     expose the same `<vsock_socket>_7785` contract; forwarding guest-initiated
     vsock connections through `codewire-vz-runner`'s Seatbelt-confined helper
     is a macOS-verified follow-up.
3. **Host-side L7 HTTP/2 (`h2c`) supervisor proxy.**
   - The local VM supervisor (`codewire-local-vmm`) binds one owner-only
     listener at `<vsock_socket>_7785` per running local VM before boot,
     re-arms listeners for running VMs on supervisor startup, and closes and
     unlinks the socket immediately on stop or hibernate.
   - **Header hygiene & query refusal:** Incoming `authorization`,
     `proxy-authorization`, `cookie`, `forwarded`, `x-forwarded-*`,
     `x-codewire-*`, and `x-real-ip` headers are stripped unconditionally, and
     requests carrying query strings are refused with `403 permission_denied`.
   - **Offline self-read only (fail-closed):**
     - `GET /_codewire/sandbox/self` returns `200 OK` JSON
       `{ "environment_id": "<uuid>", "org_id": "local", "server_url": "local://supervisor", "capabilities": ["self-read"] }`
       while the VM is starting or running (and `503` if stopped/missing).
     - `POST /codewire.v1.EnvironmentService/GetEnvironment` (self only: empty
       `org_id`/`environment_id`, `org_id == "local"` or local namespace UUID,
       and `environment_id` empty, `"self"`, this VM's UUID, or this VM's name)
       returns the local VM's live `Environment` from the supervisor without
       any cloud account or network access.
     - `POST /codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus` (self
       only) returns the live daemon status for this VM.
     - `POST /codewire.v1.PortService/ListPorts` (self only) returns the local
       VM's published host loopback ports (`http://127.0.0.1:<host_port>`).
     - `POST /codewire.v1.EnvironmentSessionService/{LaunchSession,ListSessions,GetSession,StopSession,RestartSession,SendSessionInput,ReadSessionOutput}`
       (self only) proxies durable session operations to this local VM's own
       daemon so an in-VM agent or shell can launch, list, inspect, message,
       read logs from, restart, or stop sibling sessions inside the same local
       VM (and see them in the sidebar) with zero credentials in the guest.
       `AttachSession` remains refused.
     - Any non-self target returns `403 permission_denied` (`"a sandbox token
       can only inspect its own sandbox"`).
     - Every other path or method (`ListEnvironments`, `CreateEnvironment`,
       `ApiKeyService/*`, `OrganizationService/*`, `/oauth/*`,
       `/codewire.admin.v1.*`, `/codewire.local.v1.*`, `GET /`, etc.) is refused
       with `403 permission_denied` (`no-store`).
4. **Guest CLI parity (`cw`).**
   - Inside a local VM with zero login and no `CODEWIRE_API_KEY`, `cw whoami`
     (reporting `Auth: /codewire/run/cw-api.sock (host supervisor)`), `cw info`
     (with omitted or self `ENV`), and `cw ports` (with omitted or self `ENV`)
     all work offline over `/codewire/run/cw-api.sock`.

## Mesh Peer Capabilities (`MeshMessage` & `MeshCommand`, #7478)

Target, not shipped (#7478): when a hosted `standard` Sandbox or BYOM Host VM is
attached to an active, non-revoked Codewire Mesh Network whose peer access policy
allows `managed` or `commands` (and `CODEWIRE_AGENT_MESH_ENABLED=true`),
`IssueSandboxApiToken` includes `SandboxCapability::MeshMessage` (bit 1,
`"mesh-message"`) and, when effective access allows `commands`,
`SandboxCapability::MeshCommand` (bit 2, `"mesh-command"`).

For a Mesh-attached Local VM (`cw --local create --network cloud:NAME
[--network-access ports|managed|commands]`), the host supervisor serves
self-only `ListSelfSessions` and `ReadSelfInbox` locally (available under
`self-read` even offline) and spawns an isolated host-side Mesh peer bridge
(`cw __native-mesh-peer-bridge`) per running Mesh-attached VM. Neither the
guest VM nor `Supervisor` holds the owner's OAuth/API credential:
- The host bridge resolves the owner credential in host memory, registers and
  heartbeats the local peer on `MeshPeerService` (`HeartbeatLocalMeshPeer`),
  learns the live `effective_access = min(network_policy, vm_network_access)`
  and active capabilities (`mesh-message`, `mesh-command`), and exposes an
  owner-only Unix socket (`mesh-peer.sock`) inside the VM's private `vsock/`
  directory.
- `GET /_codewire/sandbox/self` on `<vsock_socket>_7785` reports the attached
  Mesh organization and live capabilities (`["self-read"]` under `ports`,
  `["self-read", "mesh-message"]` under `managed`, and
  `["self-read", "mesh-message", "mesh-command"]` under `commands`), and
  `<vsock_socket>_7785` forwards only the permitted outbound `MeshPeerService`
  peer RPCs (`ListMeshPeers`, `SendMeshMessage`, `GetMeshMessage`,
  `WaitMeshEvents`, `AckSelfInbox`, `ReadSelfInbox` when attached,
  `ExecMeshPeerCommand`, `LaunchMeshPeerSession`) through `mesh-peer.sock`
  (works under `--policy locked` egress).
- Inbound peer operations targeting the Local VM (`SendMeshMessage` including
  passive `report = true` mailbox delivery via `LocalMeshDeliverMailboxTask` /
  `LocalMeshReadMailboxTask`,
  single-message `GetMeshMessage` reconciliation, `[Mesh reply …]` sender
  notifications, `ExecMeshPeerCommand`, and `LaunchMeshPeerSession`) are
  polled and completed by the host bridge (`PollLocalMeshPeerTask` /
  `CompleteLocalMeshPeerTask`; `AuthUser`-only, refused for `SandboxPrincipal`,
  and gated on `manage:mesh` for `cw_` API keys alongside
  `HeartbeatLocalMeshPeer`)
  against the VM's `hybrid_vsock` daemon using the digest-pinned
  `/run/codewire-runtime/cw/<64-hex>/cw` guest launcher (and `DaemonService`
  mailbox RPCs for passive reports), storing zero message
  bodies, metadata maps, or command outputs in PostgreSQL.

For a Mesh-attached Trusted Local Host (`cw create --local --type host --name
NAME --network cloud:NAME|local:NAME --access ports|managed|commands`, which
requires an explicit `--access` and never auto-attaches to a saved network
selection), `_host-daemon` serves an owner-only `cw-api.sock` (`0600`) inside
its `0700` runtime directory (`CODEWIRE_SANDBOX_API_SOCKET`, `server_url =
"local://host-daemon"`), runs the `HeartbeatLocalMeshPeer` (`placement = HOST`)
and `PollLocalMeshPeerTask` / `CompleteLocalMeshPeerTask` loop in-process, and
enforces its own `host.json` `network_access` ceiling as defence in depth before
executing any inbound task. When `cw mesh up` runs a standalone local Mesh
(`local_authorization`), `codewire-mesh` serves `MeshPeerService` in memory so
Local VMs and Trusted Local Hosts attached to `local:NAME` discover, message,
and run peer commands offline under the same capability and access ladder.

| RPC Method | Required Capability | Enforcement |
| --- | --- | --- |
| `/codewire.v1.MeshPeerService/ListMeshPeers` | `MeshMessage` | Peers on caller's own active `(org_id, network_id)` that caller is authorized to reach; never returns `pod_uid`, `claim_uid`, `pvc_uid`, or non-mesh org environments |
| `/codewire.v1.MeshPeerService/SendMeshMessage` | `MeshMessage` (managed or `report=true` passive mailbox) / `MeshCommand` (terminal) | Same `(org_id, network_id)`, non-revoked, `min(network_access, target_access)`, creator match or `operator` grant, idempotent `request_id`, `<= 64 KiB`, bounded report `status`/`metadata`, `30/min` (burst `10`), `<= 16` in-flight per pair, `hop_count <= 16`, metadata-only DB (bodies/metadata stay in target daemon's owner-private mailbox) |
| `/codewire.v1.MeshPeerService/GetMeshMessage` | `MeshMessage` | Single-message read isolation (`from_peer_id == caller` only); bounded long-poll `wait_up_to_seconds <= 10` |
| `/codewire.v1.MeshPeerService/ListSelfSessions` | `SelfRead` or `MeshMessage` | `self` only |
| `/codewire.v1.MeshPeerService/ReadSelfInbox` | `SelfRead` or `MeshMessage` | `self` only; merges managed inbox + passive mailbox with cursor overlay (`unread_only`, `all_sessions`, `status_filter`, `from_peer_filter`) |
| `/codewire.v1.MeshPeerService/WaitMeshEvents` | `SelfRead` (inbox-only) / `MeshMessage` (`message_ids` non-empty) | `self` only on `watch_inbox`, single-sender isolation (`from_peer_id == caller`) on every `message_id`; bounded level-triggered long-poll `wait_up_to_seconds <= 10` |
| `/codewire.v1.MeshPeerService/AckSelfInbox` | `SelfRead` or `MeshMessage` | `self` only; explicit cursor advance (`mesh_inbox_cursors`, never auto-acked on read) |
| `/codewire.v1.MeshPeerService/ExecMeshPeerCommand` | `MeshCommand` | Effective access must be `commands`; same network + creator/operator gate |
| `/codewire.v1.MeshPeerService/LaunchMeshPeerSession` | `MeshCommand` | Effective access must be `commands`; same network + creator/operator gate |

When a remote managed agent finishes a turn triggered by `SendMeshMessage`, its
daemon calls `WorkspaceBindingService.DeliverMeshReply` on `:8087` (authenticated
by live Pod `TokenReview` + Pod IP); orchestration verifies
`(message_id, to_peer_id == calling_pod_env)` and atomically delivers one
deterministic `MessageAction::Notification` into the sender's inbox.

## Phase 2 Capabilities (`sandbox:spawn`, #7192)

Opt-in delegated sandbox creation from inside a running hosted `standard`
Sandbox without placing any user credential or API key inside the guest VM.

### Opt-in & Ancestry Model

- **Default off:** Sandboxes created without `--allow-spawn` (`allow_spawn = false`)
  have `spawn_max_depth = 0`, `spawn_max_children = 0`, and never receive
  `SandboxCapability::Spawn` (bit 3, `"sandbox:spawn"`).
- **Opt-in at create time:** Human callers pass `--allow-spawn` on `cw create`
  (or `CreateEnvironmentRequest.allow_spawn = true`), with optional bounds:
  - `spawn_max_depth`: default `1`, allowed range `1..=3`.
  - `spawn_max_children`: default `5`, allowed range `1..=20` (active
    non-destroyed descendants under the root sandbox).
- **Ancestry columns on `environments`:**
  - `parent_environment_id`: direct parent environment ID (`NULL` for roots).
  - `root_environment_id`: root of the spawn tree (`NULL` for non-spawn roots;
    set to the root sandbox's ID for every descendant).
  - `spawn_depth`: `0` for roots; `parent.spawn_depth + 1` for descendants.
  - `spawn_max_depth`, `spawn_max_children`: effective bounds on the tree.
- **Minting rule:** `IssueSandboxApiToken` grants `SandboxCapability::Spawn`
  only when the sandbox has `spawn_max_depth > 0 && spawn_depth < spawn_max_depth`.
  Leaf descendants (`spawn_depth == spawn_max_depth`) never receive `Spawn`.

### Security Invariants

1. **Descendant-only isolation:** Every `Spawn`-gated RPC verifies via recursive
   ancestry lookup that the target environment is a strict descendant of
   `caller.environment_id` (and in `caller.org_id`). Targeting the parent,
   siblings, or unrelated org environments fails with `403 sandbox_permission_denied`.
2. **Depth and fan-out bounds:**
   - `child.spawn_depth = parent.spawn_depth + 1 <= parent.spawn_max_depth`.
   - Active (non-destroyed) descendants under `root_environment_id` must be
     strictly `< root.spawn_max_children` (checked atomically alongside org
     environment limits).
   - A child cannot widen `spawn_max_depth` or `spawn_max_children` above its
     parent's effective bounds.
3. **Egress monotonicity (`child_egress <= parent_egress`):**
   - If the parent has a non-`open` network policy (e.g. `locked` or a custom
     policy), omitting `network_policy` on child create **inherits** the parent's
     policy.
   - Requesting a wider policy (e.g. `open` from a `locked` or custom-policy
     parent, or a different custom policy from a `locked` parent) is refused with
     `403 sandbox_permission_denied`.
4. **No privilege or credential escalation:**
   - Sandbox callers cannot attach secret projects, user/org secrets, credential
     profiles, repositories (directly or through a preset with `repositories`,
     which would authorize the creator's GitHub connection), Codewire Mesh
     networks (`network`, `network_access`, or `project_spec.network`), BYOM
     host placement, Tailscale, disk snapshots, or `confidential` isolation
     tier.
5. **Parent-bound auto-cleanup:**
   - Stopping (or hibernating) a parent stops its running/starting descendants.
   - Deleting a parent deletes its non-destroyed descendants.

### Allowed RPCs under `SandboxCapability::Spawn`

| RPC Method | Required Capability | Scope |
| --- | --- | --- |
| `/codewire.v1.EnvironmentService/CreateEnvironment` | `Spawn` | Creates child under `caller` subject to depth, count, egress, and non-escalation invariants |
| `/codewire.v1.EnvironmentService/ListEnvironments` | `Spawn` | Returns only descendants of `caller` (never siblings/parents/unrelated org envs) |
| `/codewire.v1.EnvironmentService/GetEnvironment` | `SelfRead` (self) / `Spawn` (descendants) | `self` or strict descendant of `caller` |
| `/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus` | `SelfRead` (self) / `Spawn` (descendants) | `self` or strict descendant of `caller` |
| `/codewire.v1.EnvironmentService/StopEnvironment` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.EnvironmentService/DeleteEnvironment` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.ExecService/Exec` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.ExecService/StreamExec` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.ExecService/Run` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.FileService/ListFiles` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.FileService/StatFile` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.FileService/DownloadFile` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.FileService/UploadFile` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.FileService/WriteFiles` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.FileService/Mkdir` | `Spawn` | Strict descendant of `caller` only |
| `/codewire.v1.FileService/Remove` | `Spawn` | Strict descendant of `caller` only |
