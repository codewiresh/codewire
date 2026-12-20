-- Per-sandbox XFCE desktop wallpaper preference ('anime' | 'black').
-- Defaults to 'anime' so every existing and new Sandbox picks randomly from
-- the shipped anime wallpapers unless the user selects solid black.
--
-- Compatible: purely additive column with default 'anime'.
-- Rollback:
--   ALTER TABLE ONLY public.environments DROP COLUMN desktop_wallpaper;

ALTER TABLE ONLY public.environments
    ADD COLUMN desktop_wallpaper text DEFAULT 'anime'::text NOT NULL
        CONSTRAINT environments_desktop_wallpaper_check
            CHECK (desktop_wallpaper = ANY (ARRAY['anime'::text, 'black'::text]));
