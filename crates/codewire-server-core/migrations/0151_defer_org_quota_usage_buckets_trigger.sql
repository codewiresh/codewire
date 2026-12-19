-- Defer org_quota_usage_buckets maintenance to transaction COMMIT so concurrent
-- environment inserts hold a bucket row lock only during COMMIT (<1 ms) instead
-- of across post-insert admission work inside the transaction, preventing 5 s
-- lock_timeout failures under 100-way cold create bursts on one organization.
--
-- Split into an INSERT/DELETE deferred constraint trigger plus a filtered
-- UPDATE deferred constraint trigger (`WHEN` on quota-relevant columns only)
-- so unrelated UPDATEs never enqueue pending trigger events on `environments`.
--
-- Keeps all accounting atomic within the transaction (rollbacks still revert
-- cleanly) and preserves ShardedBucket admission (which explicitly locks its
-- target bucket row before INSERT).
--
-- Metadata-only SHARE ROW EXCLUSIVE DDL on public.environments (no table scan);
-- guarded by a 5 s local lock_timeout (#8178).

SET LOCAL lock_timeout = '5s';

DROP TRIGGER IF EXISTS trg_environments_org_quota_usage_buckets ON public.environments;

CREATE CONSTRAINT TRIGGER trg_environments_org_quota_usage_buckets_ins_del
    AFTER INSERT OR DELETE
    ON public.environments
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_sync_org_quota_usage_buckets();

CREATE CONSTRAINT TRIGGER trg_environments_org_quota_usage_buckets_upd
    AFTER UPDATE
    ON public.environments
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (
        OLD.org_id IS DISTINCT FROM NEW.org_id
        OR OLD.state IS DISTINCT FROM NEW.state
        OR OLD.desired_state IS DISTINCT FROM NEW.desired_state
        OR OLD.type IS DISTINCT FROM NEW.type
        OR OLD.runtime_backend IS DISTINCT FROM NEW.runtime_backend
        OR OLD.cpu_millicores IS DISTINCT FROM NEW.cpu_millicores
        OR OLD.memory_mb IS DISTINCT FROM NEW.memory_mb
    )
    EXECUTE FUNCTION public.codewire_sync_org_quota_usage_buckets();
