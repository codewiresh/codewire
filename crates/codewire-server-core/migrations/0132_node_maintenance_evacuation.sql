-- Cross-node maintenance evacuation tracking on node_maintenance_sandboxes (#8022).
--
-- Widens node_maintenance_sandboxes.action to allow 'migrate', widens
-- node_maintenance_sandboxes.phase to allow 'migrating' and 'migrated', and
-- adds nullable target_node so PrepareNodeMaintenance can evacuate running
-- standard Sandboxes to healthy peer runtime nodes while falling back to
-- same-node hibernate when no peer has headroom.
--
-- Compatible: purely additive column + CHECK constraint relaxations.
-- Rollback (once no row holds action = 'migrate', phase IN ('migrating', 'migrated'),
-- or target_node IS NOT NULL):
--   ALTER TABLE ONLY public.node_maintenance_sandboxes
--     DROP CONSTRAINT node_maintenance_sandboxes_target_node_check,
--     DROP COLUMN target_node,
--     DROP CONSTRAINT node_maintenance_sandboxes_action_check,
--     ADD CONSTRAINT node_maintenance_sandboxes_action_check
--       CHECK (action IN ('hibernate', 'unsupported')),
--     DROP CONSTRAINT node_maintenance_sandboxes_phase_check,
--     ADD CONSTRAINT node_maintenance_sandboxes_phase_check
--       CHECK (phase IN ('pending', 'hibernating', 'hibernated', 'resuming', 'resumed', 'fallback', 'failed'));
ALTER TABLE ONLY public.node_maintenance_sandboxes
    ADD COLUMN target_node text,
    ADD CONSTRAINT node_maintenance_sandboxes_target_node_check
        CHECK (target_node IS NULL OR btrim(target_node) <> ''),
    DROP CONSTRAINT node_maintenance_sandboxes_action_check,
    ADD CONSTRAINT node_maintenance_sandboxes_action_check
        CHECK (action IN ('hibernate', 'migrate', 'unsupported')),
    DROP CONSTRAINT node_maintenance_sandboxes_phase_check,
    ADD CONSTRAINT node_maintenance_sandboxes_phase_check
        CHECK (phase IN (
            'pending',
            'hibernating',
            'hibernated',
            'migrating',
            'migrated',
            'resuming',
            'resumed',
            'fallback',
            'failed'
        ));
