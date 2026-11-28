-- Organizations opt in to Automations through the global administration page.
ALTER TABLE organizations
    ADD COLUMN automations_enabled BOOLEAN NOT NULL DEFAULT FALSE;
