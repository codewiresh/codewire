-- Verified Cloud Hypervisor live-checkpoint metadata for hosted `standard`
-- snapshots (#7242; docs/journeys/snapshots-and-forks.md `snap-capture-live`,
-- `snap-fork`).
--
-- hosted_snapshots.live_checkpoint_record: populated ONLY when a live running
-- `standard` Sandbox snapshot ran with `interception = true` on its live
-- workspace binding (#4002) AND host-observed `cw __pod-runtime` logs emitted
-- a valid `vm-snapshot-record {"event":"captured",...}` line before the raw
-- VolumeSnapshot was taken. Holds the JSONB compatibility metadata needed on
-- fork (`restore_generation`, `vmm_sha256`, `runtime_image_digest`,
-- `image_disk_id`, `build_id`, `config_sha256`, `state_sha256`,
-- `memory_bytes`, `vcpu_count`, `memory_mib`, `at_unix_ms`) to decide whether
-- `CreateEnvironment` injects `CODEWIRE_VM_RESTORE_GENERATION` for Cloud
-- Hypervisor `--restore`. NULL for every stopped, hibernated, already-paused,
-- non-intercepted, or capture-fallback snapshot.
--
-- Compatible: the new column is nullable with no rewrite of existing rows, and
-- older code ignores it (falling back to cold boot from `state.raw`).
-- Rollback is forward only (docs/dev/DATABASE-MIGRATIONS.md); reverting the
-- code keeps this migration file in history and ignores the column. The
-- migration test proves the column and its CHECK constraint can be dropped to
-- restore the exact pre-0097 schema fingerprint.
ALTER TABLE ONLY public.hosted_snapshots
    ADD COLUMN live_checkpoint_record jsonb,
    ADD CONSTRAINT hosted_snapshots_live_checkpoint_record_check
        CHECK (
            live_checkpoint_record IS NULL
            OR jsonb_typeof(live_checkpoint_record) = 'object'
        );
