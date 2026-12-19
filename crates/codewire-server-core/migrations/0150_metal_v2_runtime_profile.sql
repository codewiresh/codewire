-- Allow the opt-in `metal-v2` runtime profile on `public.environments` (#8109).
--
-- Keeps `metal-v2` strictly paired with `isolation_tier = 'standard'` and
-- non-systemd workspaces, while preserving every other runtime profile rule
-- from 0082_organization_gvisor_environments.sql.
--
-- Uses `NOT VALID` + separate `VALIDATE CONSTRAINT` so adding the updated
-- CHECK constraint on the hot `environments` table avoids a full-table
-- ACCESS EXCLUSIVE validation lock during rollout (#8178).
ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_runtime_profile_check,
    ADD CONSTRAINT environments_runtime_profile_check CHECK (
        runtime_profile IN ('commodity', 'standard', 'confidential', 'gvisor', 'runc', 'none', 'metal-v2', '')
        AND (isolation_tier <> 'confidential' OR runtime_profile = 'confidential')
        AND (isolation_tier <> 'gvisor' OR runtime_profile = 'gvisor')
        AND (runtime_profile <> 'gvisor' OR isolation_tier = 'gvisor')
        AND (runtime_profile <> 'metal-v2' OR isolation_tier = 'standard')
        AND (NOT systemd_workspace OR runtime_profile IN ('commodity', 'standard'))
    ) NOT VALID;

ALTER TABLE ONLY public.environments
    VALIDATE CONSTRAINT environments_runtime_profile_check;
