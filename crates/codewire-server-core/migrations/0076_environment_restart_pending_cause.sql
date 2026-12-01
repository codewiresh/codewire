-- A restart nobody asked for whose recovery fails first (#5997, SPEC.md
-- "Unplanned restarts"). environments.restart_pending_cause holds its cause
-- from when the Sandbox left running until it runs again, apart from the
-- error a failed recovery records. That next run records it as restarted_at
-- and restart_cause and clears it; a start or stop a member asks for clears
-- it too. Null for every existing environment.

ALTER TABLE environments
    ADD COLUMN restart_pending_cause TEXT
        CHECK (restart_pending_cause IN ('pod_failed', 'runtime_replaced', 'node_lost', 'configuration_changed'));
