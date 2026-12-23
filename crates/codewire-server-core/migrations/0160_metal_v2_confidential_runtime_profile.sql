-- Allow confidential AMD SEV-SNP environments on the `metal-v2` runtime profile
-- (`isolation_tier = 'confidential'` paired with `runtime_profile = 'metal-v2'`,
-- #8399).
--
-- Preserves every existing runtime-profile invariant from
-- 0150_metal_v2_runtime_profile.sql: `gvisor` stays 1:1 paired with
-- `isolation_tier = 'gvisor'`, `systemd_workspace` stays restricted to
-- `commodity`/`standard`, and `metal-v2` accepts only `standard` or
-- `confidential` isolation tiers.
--
-- Uses `NOT VALID` + separate `VALIDATE CONSTRAINT` so adding the updated
-- CHECK constraint on the hot `environments` table avoids a full-table
-- ACCESS EXCLUSIVE validation lock during rollout (#8178).
ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_runtime_profile_check,
    ADD CONSTRAINT environments_runtime_profile_check CHECK (
        runtime_profile IN ('commodity', 'standard', 'confidential', 'gvisor', 'runc', 'none', 'metal-v2', '')
        AND (isolation_tier <> 'confidential' OR runtime_profile IN ('confidential', 'metal-v2'))
        AND (isolation_tier <> 'gvisor' OR runtime_profile = 'gvisor')
        AND (runtime_profile <> 'gvisor' OR isolation_tier = 'gvisor')
        AND (runtime_profile <> 'metal-v2' OR isolation_tier IN ('standard', 'confidential'))
        AND (NOT systemd_workspace OR runtime_profile IN ('commodity', 'standard'))
    ) NOT VALID;

ALTER TABLE ONLY public.environments
    VALIDATE CONSTRAINT environments_runtime_profile_check;
