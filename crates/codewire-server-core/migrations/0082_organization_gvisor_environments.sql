-- Organizations opt in to gVisor environments (#6935).
--
-- Off for every organization, existing and new: only a global administrator
-- opts one in. An environment created on the `gvisor` isolation tier records
-- `isolation_tier = 'gvisor'` and `runtime_profile = 'gvisor'` once; its
-- immutability trigger preserves that record if the organization later opts
-- out. `systemd` workspaces are never admitted on `gvisor`.
ALTER TABLE ONLY public.organizations
    ADD COLUMN gvisor_environments_enabled boolean DEFAULT false NOT NULL;

ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_isolation_tier_check,
    ADD CONSTRAINT environments_isolation_tier_check CHECK (
        isolation_tier = ANY (ARRAY['standard'::text, 'confidential'::text, 'gvisor'::text])
    );

ALTER TABLE ONLY public.environment_usage_billing_tiers
    DROP CONSTRAINT environment_usage_billing_tiers_runtime_tier_check,
    ADD CONSTRAINT environment_usage_billing_tiers_runtime_tier_check CHECK (
        runtime_tier = ANY (ARRAY['standard'::text, 'confidential'::text, 'gvisor'::text])
    );

ALTER TABLE ONLY public.environments
    DROP CONSTRAINT environments_runtime_profile_check,
    ADD CONSTRAINT environments_runtime_profile_check CHECK (
        runtime_profile IN ('commodity', 'standard', 'confidential', 'gvisor', 'runc', 'none', '')
        AND (isolation_tier <> 'confidential' OR runtime_profile = 'confidential')
        AND (isolation_tier <> 'gvisor' OR runtime_profile = 'gvisor')
        AND (runtime_profile <> 'gvisor' OR isolation_tier = 'gvisor')
        AND (NOT systemd_workspace OR runtime_profile IN ('commodity', 'standard'))
    );

CREATE OR REPLACE FUNCTION public.codewire_environment_runtime_profile_default() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NEW.isolation_tier = 'confidential' AND NEW.runtime_profile = 'commodity' THEN
        NEW.runtime_profile := 'confidential';
    ELSIF NEW.isolation_tier = 'gvisor' AND NEW.runtime_profile = 'commodity' THEN
        NEW.runtime_profile := 'gvisor';
    ELSIF NEW.systemd_runtime_profile IS NOT NULL AND NEW.runtime_profile = 'commodity' THEN
        NEW.runtime_profile := NEW.systemd_runtime_profile;
    END IF;
    RETURN NEW;
END;
$$;
