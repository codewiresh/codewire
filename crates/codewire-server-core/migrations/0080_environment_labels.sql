-- Environment labels (#5804, SPEC.md "Environments").
--
-- environments.labels: the keys and values an environment's users set to find
-- and group it, a JSON object of strings. Codewire stores and returns them and
-- never reads them to decide anything. Their limits (count, key and value
-- shape) are checked by the API on the resulting set; the database only holds
-- the shape, so a later change to a limit needs no migration. Every existing
-- row and every create that names none has the empty object.
--
-- environments_labels_idx serves ListEnvironments' filter, which lists an
-- environment only when its labels contain every given pair (`@>`).
--
-- The column has a constant default, so no row is rewritten, and older code
-- that does not read it keeps working. Rollback drops the index, the check and
-- the column; labels are then lost.
ALTER TABLE ONLY public.environments
    ADD COLUMN labels jsonb DEFAULT '{}'::jsonb NOT NULL,
    ADD CONSTRAINT environments_labels_object_check
        CHECK (jsonb_typeof(labels) = 'object');

CREATE INDEX environments_labels_idx ON public.environments
    USING gin (labels jsonb_path_ops);
