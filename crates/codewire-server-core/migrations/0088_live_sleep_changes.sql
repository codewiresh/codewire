-- Live sleep and hibernate changes (#7010): extend environments_live_changes so
-- suspend, resume, hibernate, hibernate fallback, and stop-reason updates emit
-- environment_changes notices at commit alongside the columns from 0045.
--
-- Compatible: the trigger only adds columns to the existing notification; older
-- binaries ignore extra wakes and re-read authorized state as usual. Rollback
-- is forward only (docs/dev/DATABASE-MIGRATIONS.md).

DROP TRIGGER environments_live_changes ON public.environments;

CREATE TRIGGER environments_live_changes
    AFTER UPDATE OF name, state, desired_state, error_reason, recoverable, cpu_millicores, memory_mb,
        disk_gb, ttl_seconds, shutdown_at, deletion_requested_at, deletion_grace_until, protected,
        isolation_tier, started_at, stopped_at, destroyed_at,
        stop_reason, suspended_at, hibernated_at, hibernate_reason, hibernate_fallback_reason
    ON public.environments
    FOR EACH ROW
    WHEN (OLD.name IS DISTINCT FROM NEW.name
          OR OLD.state IS DISTINCT FROM NEW.state
          OR OLD.desired_state IS DISTINCT FROM NEW.desired_state
          OR OLD.error_reason IS DISTINCT FROM NEW.error_reason
          OR OLD.recoverable IS DISTINCT FROM NEW.recoverable
          OR OLD.cpu_millicores IS DISTINCT FROM NEW.cpu_millicores
          OR OLD.memory_mb IS DISTINCT FROM NEW.memory_mb
          OR OLD.disk_gb IS DISTINCT FROM NEW.disk_gb
          OR OLD.ttl_seconds IS DISTINCT FROM NEW.ttl_seconds
          OR OLD.shutdown_at IS DISTINCT FROM NEW.shutdown_at
          OR OLD.deletion_requested_at IS DISTINCT FROM NEW.deletion_requested_at
          OR OLD.deletion_grace_until IS DISTINCT FROM NEW.deletion_grace_until
          OR OLD.protected IS DISTINCT FROM NEW.protected
          OR OLD.isolation_tier IS DISTINCT FROM NEW.isolation_tier
          OR OLD.started_at IS DISTINCT FROM NEW.started_at
          OR OLD.stopped_at IS DISTINCT FROM NEW.stopped_at
          OR OLD.destroyed_at IS DISTINCT FROM NEW.destroyed_at
          OR OLD.stop_reason IS DISTINCT FROM NEW.stop_reason
          OR OLD.suspended_at IS DISTINCT FROM NEW.suspended_at
          OR OLD.hibernated_at IS DISTINCT FROM NEW.hibernated_at
          OR OLD.hibernate_reason IS DISTINCT FROM NEW.hibernate_reason
          OR OLD.hibernate_fallback_reason IS DISTINCT FROM NEW.hibernate_fallback_reason)
    EXECUTE FUNCTION public.codewire_notify_environment_change();
