-- The workflow run whose setup activity holds a Sandbox's setup lease
-- (#6153, docs/dev/ORCHESTRATION-FENCING.md "Setup lease"). Activity ids and
-- attempts are per run, so after a run takes over a closed run's generation
-- two runs' setups can share a lease identity. The run tells the new run's
-- setup that the lease belongs to a run that no longer holds the claim, so
-- it reaps that run's exec before launching its own. It is set with the
-- owner and cleared with it. A lease taken before this carries no run.
ALTER TABLE public.sandbox_environment_backend
    ADD COLUMN setup_owner_workflow_run_id text,
    ADD CONSTRAINT chk_sandbox_setup_owner_workflow_run CHECK (
        setup_owner_workflow_run_id IS NULL
        OR (setup_owner_generation IS NOT NULL AND btrim(setup_owner_workflow_run_id) <> ''));
