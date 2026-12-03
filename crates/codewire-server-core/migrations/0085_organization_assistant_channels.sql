-- Organizations opt in to Assistant channels through the global administration page.
ALTER TABLE organizations
    ADD COLUMN assistant_channels_enabled BOOLEAN NOT NULL DEFAULT FALSE;
