-- Sharded per-organization active environment quota usage buckets (8 shards per
-- organization) maintained atomically by trigger on public.environments.
--
-- Allows concurrent finite-quota creates for the same organization to execute
-- in parallel across 8 bucket rows under pg_advisory_xact_lock_shared while
-- mathematically guaranteeing SUM(buckets) <= 8 * floor(cap / 8) <= cap and
-- falling back cleanly to exclusive org-quota-admission on overflow, small
-- caps, or tightening.

CREATE TABLE public.org_quota_usage_buckets (
    org_id TEXT NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    bucket_id SMALLINT NOT NULL CHECK (bucket_id >= 0 AND bucket_id < 8),
    active_total INTEGER NOT NULL DEFAULT 0 CHECK (active_total >= 0),
    active_sandbox INTEGER NOT NULL DEFAULT 0 CHECK (active_sandbox >= 0),
    total_cpu_millicores BIGINT NOT NULL DEFAULT 0 CHECK (total_cpu_millicores >= 0),
    total_memory_mb BIGINT NOT NULL DEFAULT 0 CHECK (total_memory_mb >= 0),
    PRIMARY KEY (org_id, bucket_id)
);

CREATE OR REPLACE FUNCTION public.codewire_org_quota_bucket(env_id TEXT)
RETURNS SMALLINT
LANGUAGE sql
IMMUTABLE
STRICT
AS $$
    SELECT ((hashtext(env_id) & 2147483647) % 8)::smallint;
$$;

CREATE OR REPLACE FUNCTION public.codewire_environment_counts_toward_quota(
    env_state TEXT,
    env_desired_state TEXT
)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT env_state NOT IN ('destroyed', 'destroying', 'error', 'archived')
       AND NOT (env_state = 'stopped' AND env_desired_state IS DISTINCT FROM 'started');
$$;

CREATE OR REPLACE FUNCTION public.codewire_sync_org_quota_usage_buckets()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    old_active BOOLEAN := FALSE;
    new_active BOOLEAN := FALSE;
    old_bucket SMALLINT;
    new_bucket SMALLINT;
    old_sandbox INTEGER := 0;
    new_sandbox INTEGER := 0;
    old_cpu BIGINT := 0;
    new_cpu BIGINT := 0;
    old_mem BIGINT := 0;
    new_mem BIGINT := 0;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN
        old_active := public.codewire_environment_counts_toward_quota(OLD.state, OLD.desired_state);
        IF old_active THEN
            old_bucket := public.codewire_org_quota_bucket(OLD.id);
            old_sandbox := CASE WHEN OLD.type = 'sandbox' THEN 1 ELSE 0 END;
            old_cpu := CASE WHEN OLD.runtime_backend = 'kubernetes' THEN OLD.cpu_millicores::bigint ELSE 0 END;
            old_mem := CASE WHEN OLD.runtime_backend = 'kubernetes' THEN OLD.memory_mb::bigint ELSE 0 END;
        END IF;
    END IF;

    IF TG_OP = 'INSERT' OR TG_OP = 'UPDATE' THEN
        new_active := public.codewire_environment_counts_toward_quota(NEW.state, NEW.desired_state);
        IF new_active THEN
            new_bucket := public.codewire_org_quota_bucket(NEW.id);
            new_sandbox := CASE WHEN NEW.type = 'sandbox' THEN 1 ELSE 0 END;
            new_cpu := CASE WHEN NEW.runtime_backend = 'kubernetes' THEN NEW.cpu_millicores::bigint ELSE 0 END;
            new_mem := CASE WHEN NEW.runtime_backend = 'kubernetes' THEN NEW.memory_mb::bigint ELSE 0 END;
        END IF;
    END IF;

    IF old_active AND new_active AND OLD.org_id = NEW.org_id AND old_bucket = new_bucket THEN
        IF old_sandbox <> new_sandbox OR old_cpu <> new_cpu OR old_mem <> new_mem THEN
            INSERT INTO public.org_quota_usage_buckets (
                org_id, bucket_id, active_total, active_sandbox, total_cpu_millicores, total_memory_mb
            )
            VALUES (
                NEW.org_id,
                new_bucket,
                0,
                GREATEST(0, new_sandbox - old_sandbox),
                GREATEST(0, new_cpu - old_cpu),
                GREATEST(0, new_mem - old_mem)
            )
            ON CONFLICT (org_id, bucket_id) DO UPDATE
               SET active_sandbox = GREATEST(0, public.org_quota_usage_buckets.active_sandbox + (new_sandbox - old_sandbox)),
                   total_cpu_millicores = GREATEST(0, public.org_quota_usage_buckets.total_cpu_millicores + (new_cpu - old_cpu)),
                   total_memory_mb = GREATEST(0, public.org_quota_usage_buckets.total_memory_mb + (new_mem - old_mem));
        END IF;
        RETURN NEW;
    END IF;

    IF old_active THEN
        UPDATE public.org_quota_usage_buckets
           SET active_total = GREATEST(0, active_total - 1),
               active_sandbox = GREATEST(0, active_sandbox - old_sandbox),
               total_cpu_millicores = GREATEST(0, total_cpu_millicores - old_cpu),
               total_memory_mb = GREATEST(0, total_memory_mb - old_mem)
         WHERE org_id = OLD.org_id
           AND bucket_id = old_bucket;
    END IF;

    IF new_active THEN
        INSERT INTO public.org_quota_usage_buckets (
            org_id, bucket_id, active_total, active_sandbox, total_cpu_millicores, total_memory_mb
        )
        VALUES (NEW.org_id, new_bucket, 1, new_sandbox, new_cpu, new_mem)
        ON CONFLICT (org_id, bucket_id) DO UPDATE
           SET active_total = public.org_quota_usage_buckets.active_total + 1,
               active_sandbox = public.org_quota_usage_buckets.active_sandbox + EXCLUDED.active_sandbox,
               total_cpu_millicores = public.org_quota_usage_buckets.total_cpu_millicores + EXCLUDED.total_cpu_millicores,
               total_memory_mb = public.org_quota_usage_buckets.total_memory_mb + EXCLUDED.total_memory_mb;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_environments_org_quota_usage_buckets
    AFTER INSERT
       OR UPDATE OF org_id, state, desired_state, type, runtime_backend, cpu_millicores, memory_mb
       OR DELETE
    ON public.environments
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_sync_org_quota_usage_buckets();

-- Backfill existing active environments into their deterministic buckets.
INSERT INTO public.org_quota_usage_buckets (
    org_id, bucket_id, active_total, active_sandbox, total_cpu_millicores, total_memory_mb
)
SELECT
    org_id,
    public.codewire_org_quota_bucket(id) AS bucket_id,
    COUNT(*)::integer AS active_total,
    COUNT(*) FILTER (WHERE type = 'sandbox')::integer AS active_sandbox,
    COALESCE(SUM(cpu_millicores) FILTER (WHERE runtime_backend = 'kubernetes'), 0)::bigint AS total_cpu_millicores,
    COALESCE(SUM(memory_mb) FILTER (WHERE runtime_backend = 'kubernetes'), 0)::bigint AS total_memory_mb
FROM public.environments
WHERE public.codewire_environment_counts_toward_quota(state, desired_state)
GROUP BY org_id, public.codewire_org_quota_bucket(id)
ON CONFLICT (org_id, bucket_id) DO UPDATE
   SET active_total = EXCLUDED.active_total,
       active_sandbox = EXCLUDED.active_sandbox,
       total_cpu_millicores = EXCLUDED.total_cpu_millicores,
       total_memory_mb = EXCLUDED.total_memory_mb;
