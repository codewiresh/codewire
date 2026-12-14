-- Multi-region & cell placement model (#7668, #7671):
-- Adds immutable `region` and `cell_id` placement columns to `environments`,
-- `hosted_snapshots`, `environment_checkpoints`, and `environment_fork_captures`.
-- Existing rows default to `('eu', 'eu-1')`, and a BEFORE UPDATE
-- trigger enforces that `(region, cell_id)` can never be mutated once written.
--
-- Compatible: purely additive columns with defaults, CHECK constraints,
-- indexes, and BEFORE UPDATE immutability triggers. Older binaries ignore the
-- new columns and inherit the EU default. Rollback is forward only
-- (docs/dev/DATABASE-MIGRATIONS.md); the objects added here can be dropped
-- cleanly once no writer references them:
--   DROP TRIGGER IF EXISTS environment_fork_captures_region_cell_immutable ON public.environment_fork_captures;
--   DROP TRIGGER IF EXISTS environment_checkpoints_region_cell_immutable ON public.environment_checkpoints;
--   DROP TRIGGER IF EXISTS hosted_snapshots_region_cell_immutable ON public.hosted_snapshots;
--   DROP TRIGGER IF EXISTS environments_region_cell_immutable ON public.environments;
--   DROP FUNCTION IF EXISTS public.codewire_region_cell_immutable();
--   DROP INDEX IF EXISTS public.idx_hosted_snapshots_org_region;
--   DROP INDEX IF EXISTS public.idx_environments_cell_id;
--   DROP INDEX IF EXISTS public.idx_environments_org_region;
--   ALTER TABLE public.environment_fork_captures DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region;
--   ALTER TABLE public.environment_checkpoints DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region;
--   ALTER TABLE public.hosted_snapshots DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region;
--   ALTER TABLE public.environments DROP COLUMN IF EXISTS cell_id, DROP COLUMN IF EXISTS region;

ALTER TABLE public.environments
    ADD COLUMN region text NOT NULL DEFAULT 'eu'
        CONSTRAINT environments_region_check CHECK (region ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    ADD COLUMN cell_id text NOT NULL DEFAULT 'eu-1'
        CONSTRAINT environments_cell_id_check CHECK (cell_id ~ '^[a-z0-9][a-z0-9-]{0,63}$');

ALTER TABLE public.hosted_snapshots
    ADD COLUMN region text NOT NULL DEFAULT 'eu'
        CONSTRAINT hosted_snapshots_region_check CHECK (region ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    ADD COLUMN cell_id text NOT NULL DEFAULT 'eu-1'
        CONSTRAINT hosted_snapshots_cell_id_check CHECK (cell_id ~ '^[a-z0-9][a-z0-9-]{0,63}$');

ALTER TABLE public.environment_checkpoints
    ADD COLUMN region text NOT NULL DEFAULT 'eu'
        CONSTRAINT environment_checkpoints_region_check CHECK (region ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    ADD COLUMN cell_id text NOT NULL DEFAULT 'eu-1'
        CONSTRAINT environment_checkpoints_cell_id_check CHECK (cell_id ~ '^[a-z0-9][a-z0-9-]{0,63}$');

ALTER TABLE public.environment_fork_captures
    ADD COLUMN region text NOT NULL DEFAULT 'eu'
        CONSTRAINT environment_fork_captures_region_check CHECK (region ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    ADD COLUMN cell_id text NOT NULL DEFAULT 'eu-1'
        CONSTRAINT environment_fork_captures_cell_id_check CHECK (cell_id ~ '^[a-z0-9][a-z0-9-]{0,63}$');

CREATE INDEX idx_environments_org_region
    ON public.environments (org_id, region);

CREATE INDEX idx_environments_cell_id
    ON public.environments (cell_id);

CREATE INDEX idx_hosted_snapshots_org_region
    ON public.hosted_snapshots (org_id, region);

CREATE FUNCTION public.codewire_region_cell_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NEW.region IS DISTINCT FROM OLD.region
       OR NEW.cell_id IS DISTINCT FROM OLD.cell_id THEN
        RAISE EXCEPTION USING
            ERRCODE = '23514',
            MESSAGE = format(
                '%s region and cell_id are immutable (old=(%s, %s), new=(%s, %s))',
                TG_TABLE_NAME,
                OLD.region,
                OLD.cell_id,
                NEW.region,
                NEW.cell_id
            );
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER environments_region_cell_immutable
    BEFORE UPDATE ON public.environments
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_region_cell_immutable();

CREATE TRIGGER hosted_snapshots_region_cell_immutable
    BEFORE UPDATE ON public.hosted_snapshots
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_region_cell_immutable();

CREATE TRIGGER environment_checkpoints_region_cell_immutable
    BEFORE UPDATE ON public.environment_checkpoints
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_region_cell_immutable();

CREATE TRIGGER environment_fork_captures_region_cell_immutable
    BEFORE UPDATE ON public.environment_fork_captures
    FOR EACH ROW
    EXECUTE FUNCTION public.codewire_region_cell_immutable();
