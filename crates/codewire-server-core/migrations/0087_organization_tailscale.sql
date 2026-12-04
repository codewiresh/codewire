-- Organizations opt in to managed Tailscale through the global administration page (#5741).
ALTER TABLE organizations
    ADD COLUMN tailscale_enabled BOOLEAN NOT NULL DEFAULT FALSE;
