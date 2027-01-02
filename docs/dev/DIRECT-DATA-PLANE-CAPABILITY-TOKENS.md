# Direct Data-Plane Routing & Locally Verified Capability Tokens

Status: Design + Phase 1 implementation (`#9266`, under `#8109`).

## 1. Problem & Goals

Today, interactive and bulk data-plane operations (`cw exec`, `cw shell`, and
`cw cp`) on `metal-v2` sandboxes traverse a double proxy through the control
plane:

```text
Client -> Edge -> codewire-orchestration -> mTLS H2 -> cw-metal-worker -> vsock -> guest (cw-daemon / sshd)
```

In addition, authentication between `codewire-orchestration` and
`cw-metal-worker` relies on a cluster-wide static bearer token
(`CW_METAL_AUTH_TOKEN`) paired with a `ControlPlane` mTLS client certificate,
while per-VM credential attestation issues synchronous `POST /v1/attest` RPCs
across the network.

This design achieves two goals behind explicit, backwards-compatible feature
flags:

1. **Zero-RTT local authorization on `cw-metal-worker`:** Replace network
   attestation hops on hot data-plane paths with short-lived (`<= 60 s`)
   Ed25519-signed capability tokens verified locally in memory (`< 30 us`,
   0 network RTT) against the node's live VM table, epoch watermarks, and
   overlay state.
2. **Direct Edge-to-Node data plane:** Allow least-privilege Edge gateways
   (mTLS role `EdgeGateway`, holding no static `CW_METAL_AUTH_TOKEN` and barred
   from all VM lifecycle routes) to open guest vsock tunnels directly on the
   owning compute node for `cw exec`, `cw shell`, and `cw cp`, uniformly across
   both **Talos Kubernetes** `cw-metal-worker` DaemonSet pods and **Track B**
   compute nodes running the `ext-cw-vmm-holder` system extension.

## 2. Cryptographic Design

### Why Ed25519 (over shared-secret HMAC)

An HMAC-SHA256 capability token would require distributing the signing secret
to every compute node, allowing a compromised worker to forge valid tokens for
arbitrary organizations, VMs, or peer nodes. Ed25519 gives asymmetric
separation of privilege with sub-30-microsecond local verification:

- **Control plane (`codewire-orchestration`):** Holds the Ed25519 private
  signing seed (`CapabilityAuthority`) loaded from
  `CW_METAL_CAPABILITY_SIGNING_SEED_FILE` (or falls back to the existing
  control-plane `EpochAuthority` seed with strict domain separation).
- **Compute nodes (`cw-metal-worker` on Talos K8s or Track B):** Hold only the
  Ed25519 public verifying key set (`CapabilityVerifier`) loaded from
  `CW_METAL_CAPABILITY_VERIFIER_PUBKEYS` (comma-separated hex public keys for
  zero-downtime rotation, falling back to `CW_METAL_EPOCH_VERIFIER_PUBKEY`).
  A node can verify tokens locally and can never mint one.

### Wire Format & Domain Separation

```text
cwcap.v1.<base64url-nopad(json-payload)>.<base64url-nopad(ed25519-sig-64b)>
```

- Maximum wire length: `4096` bytes (rejected before decoding).
- Signing transcript:
  `len_be32("codewire.metal.capability.v1") || "codewire.metal.capability.v1" || len_be32(payload_bytes) || payload_bytes`.
- Because the domain separator is distinct from
  `codewire.metal.migration.epoch.v1` and inline workspace binding transcripts,
  signatures can never cross protocol domains even when sharing a root seed.
- Verification uses `ed25519_dalek::VerifyingKey::verify_strict` (rejecting
  small-order keys and malleable signatures) and constant-time comparisons
  (`subtle::ConstantTimeEq` over SHA-256 digests) for key-ID and identity
  bindings (`org_id`, `environment_id`, `vm_id`, `node_id`).
- JSON payload decoding uses `#[serde(deny_unknown_fields)]`; unknown fields,
  empty identifiers, control characters, or invalid `vm_id`s fail closed.

### Claims & Scope Binding

| Claim | Type | Security Binding |
|---|---|---|
| `v` | `u8` | Must equal `1`. |
| `kid` | `String` | 16-hex-char SHA-256 fingerprint of verifying key; enables multi-key rotation. |
| `jti` | `String` | 128-bit random UUID; correlates audits and enforces single-use replay protection when `single_use = true`. |
| `aud` | enum | Must match `cw-metal-worker.data-plane.v1`. |
| `org_id` | `String` | Must match `vm.record.organization_id` in constant time. |
| `environment_id` | `String` | Must match `vm.record.environment_id` in constant time. |
| `vm_id` | `String` | Must match the request path `{vm_id}` and `vm.record.vm_id`. |
| `node_id` | `String` | Must match `cw-metal-worker`'s local `node_name`. |
| `scope` | enum | Closed set: `exec` -> `exec`, `shell` -> `daemon`, `files` -> `daemon`, `ssh` -> `ssh`. |
| `migration_epoch` | `u64` | `>= 1`; must be `>= vm.record.migration_epoch`, `> fenced_epoch`, and consistent with active overlay owner/epoch. |
| `iat`, `nbf`, `exp` | `i64` | Unix seconds. Enforces `exp > iat`, `exp - iat <= 60`, `iat <= nbf <= exp`. |
| `single_use` | `bool` | When `true`, worker records `jti` in a bounded fail-closed replay table until `exp`. |

### Fail-Closed Clock Skew Policy

- Default tolerated forward skew: `5 s` (hard-capped at `<= 10 s`).
- Future `iat` or `nbf` beyond `now + max_skew` fails closed (`401`).
- Expiry is a **hard deadline**: `now >= exp` always fails closed (`401`);
  clock skew never extends a token past `exp`.
- Any token with `exp - iat > 60 s` is rejected regardless of signature
  validity, bounding blast radius even if an issuer is misconfigured.

## 3. Local Verification on `cw-metal-worker` (Zero Network RTT)

On `POST /v1/vms/{vm_id}/tunnel/{target}` and
`GET /v1/vms/{vm_id}/connect/{target}`, `cw-metal-worker` authorizes the
request **before** waking a paused VM or opening its hybrid vsock socket:

1. **mTLS role gate (`MtlsAuthorizer`):**
   - `ControlPlane` SANs may call all control-plane routes and tunnel routes.
   - `EdgeGateway` SANs (`CW_METAL_TLS_ALLOWED_EDGE_SANS`, empty by default)
     may call **only** data-plane tunnel routes and are rejected (`403`) on
     all lifecycle, migration, `/v1/attest`, and peer snapshot routes.
   - `EdgeGateway` callers **must** present a signed `cwcap.v1.` token; static
     `CW_METAL_AUTH_TOKEN` is rejected (`401`).
   - `ControlPlane` callers remain backwards-compatible: static
     `CW_METAL_AUTH_TOKEN` still works when `X-Codewire-Capability-Token` is
     absent, while any presented `cwcap.v1.` token (in either
     `Authorization: Bearer` or `X-Codewire-Capability-Token`) is strictly
     verified fail-closed.
2. **Local crypto + state verification (`MetalVmManager::authorize_capability_tunnel`):**
   - Verify signature, `kid`, `aud`, TTL, clock skew, `node_id`, `vm_id`, and
     `scope -> target` mapping purely in memory.
   - Acquire the VM's shard lock and verify live local state:
     - VM exists in `ShardSlot::Ready`, is not `pending_migration`, is not
       `quarantined`, and is in `Running` or wakeable `Paused` phase.
     - Confidential AMD SEV-SNP VMs (`vm.confidential.is_some()`) are
       **strictly refused** (`403`) for all data-plane capability tokens;
       confidential traffic stays on guest-terminated WireGuard tailnet.
     - Constant-time match on `org_id`, `environment_id`, and `vm_id`.
     - Epoch fencing against `vm.record.migration_epoch`, persisted
       `fenced_epochs`, and local `overlay` route table (`409 StaleEpoch`).
     - If `single_use = true`, atomically insert `jti` into the bounded
       in-memory `CapabilityReplayCache` (failing closed if already redeemed
       or saturated).

Zero network calls are made during verification (`0` `POST /v1/attest` RTTs,
`0` control-plane callbacks, `0` database queries).

## 4. Direct Edge-to-Node Routing (Talos K8s & Track B)

```text
Phase 2+ direct data plane (non-confidential VMs, feature-flagged):

  1. Control-plane mint (1 small RPC, or piggybacked on resolve/create):
     Edge --(authz + route)--> codewire-orchestration
          <--(node_url, vm_id, cwcap.v1.<...>, exp<=60s)--

  2. Direct data stream (0 orchestration proxy hop, 0 /v1/attest RTT):
     Client <--> Edge --(mTLS EdgeGateway + Bearer cwcap.v1.)--> cw-metal-worker --> vsock --> guest
```

Both compute topologies expose the identical `cw-metal-worker` HTTP/2 tunnel
endpoint and `CapabilityVerifier`:

- **Talos K8s nodes:** Edge connects to the worker's Pod IP over cluster mTLS
  discovered via `EndpointSlice` (`CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE`).
- **Track B compute nodes:** Standalone bare-metal hosts running the same
  `cw-metal-worker` binary over the `ext-cw-vmm-holder` system extension expose
  the same mTLS listener on their node routable IP and verify the exact same
  `cwcap.v1.` tokens with zero Kubernetes API dependency on the data path.

If a VM live-migrates mid-flight, the old node rejects the stale epoch (`409`)
or missing VM (`404`), and the Edge requests a fresh token bound to the new
`node_id` and `migration_epoch`.

## 5. Rollout Phases

- **Phase 1 (this change):** Shared `codewire_metal_types::capability`
  authority/verifier, `MtlsCallerRole::EdgeGateway` isolation, local zero-RTT
  tunnel verification on `cw-metal-worker`, and feature-flagged capability
  token minting (`CW_METAL_CAPABILITY_TOKENS=true`) in `MetalDriver`. Default
  behaviour is 100% backwards-compatible when the flag is unset.
- **Phase 2:** Expose an internal authenticated token-minting RPC on
  `codewire-orchestration` for Edge gateways (`cw exec`, `cw shell`, `cw cp`)
  and enable direct Edge-to-Node H2 tunnel pools behind an org/global flag.
- **Phase 3:** Shift standard `metal-v2` interactive and file traffic to the
  direct Edge-to-Node path while keeping orchestration proxy fallback for
  legacy/host/confidential workloads.
