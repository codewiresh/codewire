-- Record per-slot workspace storage layout ('filesystem' | 'block') on
-- warm_pool_slots (#8177) so leasing a warm slot during a Filesystem <-> Block
-- surge-before-drain rollout atomically propagates the leased slot's actual
-- storage_layout into environments.storage_layout.
--
-- Compatible: purely additive column with default 'filesystem'.
-- Rollback (once no row holds storage_layout = 'block'):
--   ALTER TABLE ONLY public.warm_pool_slots DROP COLUMN storage_layout;

ALTER TABLE ONLY public.warm_pool_slots
    ADD COLUMN storage_layout text DEFAULT 'filesystem'::text NOT NULL
        CONSTRAINT warm_pool_slots_storage_layout_check
            CHECK (storage_layout = ANY (ARRAY['filesystem'::text, 'block'::text]));
