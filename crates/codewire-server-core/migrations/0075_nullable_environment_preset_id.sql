-- Stop requiring every sandbox row to reference an environment_presets row
-- (#6815). Sandboxes created from a raw image or custom settings without
-- selecting a preset now store preset_id = NULL instead of auto-saving an
-- environment_presets row. Existing sandboxes referencing historical
-- auto_image_ref rows remain valid through environments_preset_id_fkey.
ALTER TABLE public.environments
    DROP CONSTRAINT IF EXISTS chk_env_preset_id;
