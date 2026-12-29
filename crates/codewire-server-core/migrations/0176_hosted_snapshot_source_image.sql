-- Persist the resolved source environment image on hosted_snapshots so
-- snapshot restores default to the captured image digest even after the
-- source environment is deleted or the default workspace image rolls (#9028).

ALTER TABLE public.hosted_snapshots
    ADD COLUMN IF NOT EXISTS source_image text;

UPDATE public.hosted_snapshots s
   SET source_image = NULLIF(BTRIM(COALESCE(e.project_spec->>'image', '')), '')
  FROM public.environments e
 WHERE e.id = s.source_environment_id
   AND s.source_image IS NULL;
