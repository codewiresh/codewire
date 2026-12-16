-- Widens the unplanned-restart cause checks (#6105) so a platform release,
-- platform restart (generation change), connection change, or in-place daemon
-- restart (#6096) can be recorded with its real cause instead of
-- `configuration_changed`.
--
-- Compatible: widens existing CHECK constraints only; existing rows and older
-- binaries that write the original four causes keep working unchanged.
-- Rollback restores the original four-value CHECK constraints after clearing
-- any rows using the new values.

ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_restart_cause_check,
    ADD CONSTRAINT environments_restart_cause_check
        CHECK (restart_cause IN (
            'pod_failed',
            'runtime_replaced',
            'node_lost',
            'configuration_changed',
            'platform_release',
            'platform_restart',
            'connection_changed',
            'daemon_restarted'
        )),
    DROP CONSTRAINT environments_restart_pending_cause_check,
    ADD CONSTRAINT environments_restart_pending_cause_check
        CHECK (restart_pending_cause IN (
            'pod_failed',
            'runtime_replaced',
            'node_lost',
            'configuration_changed',
            'platform_release',
            'platform_restart',
            'connection_changed',
            'daemon_restarted'
        ));

ALTER TABLE ONLY public.sandbox_restart_notices
    DROP CONSTRAINT sandbox_restart_notices_cause_check,
    ADD CONSTRAINT sandbox_restart_notices_cause_check
        CHECK (cause IN (
            'pod_failed',
            'runtime_replaced',
            'node_lost',
            'configuration_changed',
            'platform_release',
            'platform_restart',
            'connection_changed',
            'daemon_restarted'
        ));
