-- Phase 2 opt-in sandbox:spawn ancestry and bounds (codewire#7192, docs/dev/SANDBOX-API-AUTH.md).
ALTER TABLE environments
  ADD COLUMN IF NOT EXISTS parent_environment_id TEXT REFERENCES environments(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS root_environment_id TEXT REFERENCES environments(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS spawn_depth INTEGER NOT NULL DEFAULT 0 CHECK (spawn_depth >= 0),
  ADD COLUMN IF NOT EXISTS spawn_max_depth INTEGER NOT NULL DEFAULT 0 CHECK (spawn_max_depth >= 0),
  ADD COLUMN IF NOT EXISTS spawn_max_children INTEGER NOT NULL DEFAULT 0 CHECK (spawn_max_children >= 0);

CREATE INDEX IF NOT EXISTS idx_environments_parent_environment_id
  ON environments (parent_environment_id)
  WHERE parent_environment_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_environments_root_environment_id
  ON environments (root_environment_id)
  WHERE root_environment_id IS NOT NULL;
