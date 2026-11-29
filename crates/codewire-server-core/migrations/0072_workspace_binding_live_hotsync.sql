-- Allow live hot-sync of personal access profile edits into active Pod-scoped
-- workspace bindings (#6736).
--
-- When a personal access profile advances while a bound Sandbox is running,
-- orchestration's `sync_live_workspace_binding` updates
-- `managed_credential_clients` and `projection_selection_sha256` on the active,
-- unreleased Pod-scoped (`credential_scope = 'pod'`) binding row in the same
-- transaction that advances `platform_environment_access_bindings.profile_revision`.
--
-- Every identity and scope column (`pod_uid`, `environment_id`, `namespace`,
-- `pod_name`, `claim_uid`, `sandbox_uid`, `workspace_pvc_uid`,
-- `operation_generation`, `credential_scope`, `bound_at`) remains immutable on
-- every row. `managed_credential_clients` and `projection_selection_sha256`
-- remain immutable on `'environment'`-scoped bindings and on released bindings
-- (including in the UPDATE that sets `released_at`). Release finality, single-
-- decision `interception`, single-record `bound_secrets`, and cascade-only
-- DELETE remain unchanged.
--
-- Compatible: replaces only the trigger function body, relaxing one guard for
-- live Pod-scoped rows without changing table shape or grants. Rollback is
-- forward only (docs/dev/DATABASE-MIGRATIONS.md): a new commit reverts the
-- code and keeps this file; older code never writes these columns on UPDATE.

CREATE OR REPLACE FUNCTION public.codewire_workspace_binding_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF pg_trigger_depth() <= 1 THEN
            RAISE EXCEPTION USING
                ERRCODE = '23514',
                MESSAGE = 'workspace binding is removed only with its environment';
        END IF;
        RETURN OLD;
    END IF;
    IF ROW(
           NEW.pod_uid,
           NEW.environment_id,
           NEW.namespace,
           NEW.pod_name,
           NEW.claim_uid,
           NEW.sandbox_uid,
           NEW.workspace_pvc_uid,
           NEW.operation_generation,
           NEW.credential_scope,
           NEW.bound_at
       ) IS DISTINCT FROM ROW(
           OLD.pod_uid,
           OLD.environment_id,
           OLD.namespace,
           OLD.pod_name,
           OLD.claim_uid,
           OLD.sandbox_uid,
           OLD.workspace_pvc_uid,
           OLD.operation_generation,
           OLD.credential_scope,
           OLD.bound_at
       ) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'workspace binding is immutable except its release';
    END IF;
    IF (NEW.projection_selection_sha256 IS DISTINCT FROM OLD.projection_selection_sha256
        OR NEW.managed_credential_clients IS DISTINCT FROM OLD.managed_credential_clients)
       AND (OLD.credential_scope <> 'pod'
            OR OLD.released_at IS NOT NULL
            OR NEW.released_at IS NOT NULL) THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'workspace binding is immutable except its release';
    END IF;
    IF OLD.released_at IS NOT NULL
       AND NEW.released_at IS DISTINCT FROM OLD.released_at THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'workspace binding release is final';
    END IF;
    IF OLD.interception IS NOT NULL
       AND NEW.interception IS DISTINCT FROM OLD.interception THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'workspace binding interception is decided once';
    END IF;
    -- Recorded with the interception decision or never: once either is set,
    -- the bound secrets don't change.
    IF (OLD.bound_secrets IS NOT NULL OR OLD.interception IS NOT NULL)
       AND NEW.bound_secrets IS DISTINCT FROM OLD.bound_secrets THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = 'workspace binding bound secrets are recorded once';
    END IF;
    RETURN NEW;
END;
$$;
