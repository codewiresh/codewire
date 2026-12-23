# Cell-Local NVMe Postgres & High-Throughput Create Path

This document covers the Option 1 single-ACID Postgres architecture for
high-throughput `metal-v2` VM create/delete workloads (#8613).

## Hot-Path Transaction Collapse

Plain non-confidential `metal-v2` inline creates execute at most **one**
synchronous durable Postgres write transaction on the happy path:

1. **Rate limits (0 Postgres writes on Valkey hit)**: `take_create_limits` and
   `take_start_limit` evaluate fixed-window counters in Valkey via an atomic
   Lua `EVAL` script when `CODEWIRE_RATE_LIMIT_VALKEY_URL` is configured. If
   Valkey is unconfigured or unreachable, admission falls back cleanly to the
   Postgres coalesced counter (which fails closed on database errors).
2. **Durable create + claim commit (1 synchronous TX)**:
   `try_combined_plain_metal_v2_insert` folds generated-name verification,
   sharded-bucket quota admission, `environments` insertion directly in
   `creating` / generation `1`, `environment_access`,
   `organization_mutation_leases`, `environment_operation_generation_claims`,
   `sandbox_environment_backend (namespace = 'metal-v2')`, initial logs, and
   lifecycle journal into a single transaction.
3. **Inline binding (0 Postgres writes in TX1)**: When `MetalDriver` returns
   `inline_bound = true` (`SignedInlineBinding` delivered over vsock via
   `HostedMessage::Tokens`), `try_metal_v2_inline_create` skips TX1 and its
   `pg_notify` completely, carrying the binding, trust, egress, and SSH host
   key rows into TX3.
4. **Transient running transition (async commit TX3)**:
   `commit_single_pass_create_tx3` sets `SET LOCAL synchronous_commit = off`
   (controlled by `CODEWIRE_PG_ASYNC_TRANSIENT_COMMIT`, default `true`) for
   the `creating -> running` transition and folds the deferred `metal-v2`
   binding rows into the same transaction. If the Postgres primary crashes
   before WAL flush, the durable `creating` row from step 2 remains on disk
   and Temporal/reconciler reconciles it safely.
5. **Audit events (async batched)**: `AuditBatchWriter` buffers lifecycle audit
   events (`Created`, `Deleted`, etc.) and flushes up to 128 rows every 50 ms
   in a single `UNNEST` `INSERT INTO sandbox_audit_events` statement. On
   graceful shutdown, `AuditBatchWriter::shutdown` closes the queue and drains
   all buffered rows before process exit.

## Environment Variables (All Optional; Zero Overlay Breaks)

| Variable | Default | Purpose |
| --- | --- | --- |
| `CODEWIRE_RATE_LIMIT_VALKEY_URL` | unset (Postgres) | Valkey/Redis URL (`valkey://[user:pass@]host[:port][/db]`) for hot-path create/start rate limits. Alias: `VALKEY_RATE_LIMIT_URL`. |
| `CODEWIRE_RATE_LIMIT_VALKEY_PASSWORD` | unset | Optional password override when mounted from a separate Kubernetes Secret. |
| `CODEWIRE_PG_ASYNC_TRANSIENT_COMMIT` | `true` | Enables `SET LOCAL synchronous_commit = off` on transient `creating -> running` commits in `commit_single_pass_create_tx3`. Set to `false` / `0` / `off` to force synchronous WAL flush. |

## Cell-Local NVMe CNPG Storage & Group-Commit Tuning

Network-attached block volumes cap single-primary fsync throughput at roughly
60–110 durable creates/sec. For execution cells serving high-throughput
`metal-v2` bursts (5,000–15,000 durable creates/sec per cell):

- **Local NVMe storage**: Provision CNPG cell Postgres replicas on a
  node-local NVMe `StorageClass` sized at **100–250 GiB per DB replica** with
  streaming replication across failure domains so WAL durability is preserved
  on host loss without paying network-block fsync latency on every commit.
- **WAL & group-commit parameters** (CNPG `spec.postgresql.parameters`):
  - `commit_delay: "500"` (microseconds — batches concurrent WAL flushes under burst load)
  - `commit_siblings: "4"` (only delay when at least 4 concurrent transactions are committing)
  - `wal_compression: "zstd"`
  - `synchronous_commit: "on"` (cluster default stays durable; only transient
    `creating -> running` transitions opt into `SET LOCAL synchronous_commit = off`)
  - `checkpoint_timeout: "15min"` and `max_wal_size: "16GB"` to avoid checkpoint I/O spikes.
