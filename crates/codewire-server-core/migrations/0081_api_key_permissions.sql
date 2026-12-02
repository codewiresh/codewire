-- An API key's permissions (#5688; docs/dev/AUTH-POLICY.md, "API key
-- permissions and expiry"). The Connect auth layer refuses a key a method
-- whose permission the key lacks. NULL means every permission: it is what
-- every key made before this migration holds, so nothing those keys do today
-- stops working. New keys always store an explicit array. `scopes` stays an
-- unenforced label and is never read as a permission.
--
-- The CHECK accepts only the names `ApiKeyPermission` in
-- codewire-server-core spells; a new permission is a new migration.
--
-- Compatible: older code never names the column, so the keys it makes get
-- NULL, every permission, which is what a key could do before.
-- Rollback: ALTER TABLE public.api_keys DROP COLUMN permissions;
-- Keys made after this migration then regain every permission.

ALTER TABLE public.api_keys ADD COLUMN permissions text[];

ALTER TABLE public.api_keys ADD CONSTRAINT api_keys_permissions_known CHECK (
    permissions IS NULL
    OR permissions <@ ARRAY[
        'write:environments',
        'delete:environments',
        'write:snapshots',
        'delete:snapshots',
        'write:presets',
        'delete:presets',
        'write:network_policies',
        'delete:network_policies',
        'manage:secrets',
        'manage:mesh',
        'manage:hosts',
        'manage:members'
    ]::text[]
);
