-- Host-bound generic bearer (`header`) and HTTP Basic (`basic`) credential
-- metadata (#5043).
--
-- Non-secret binding metadata (hosts, presentation, headers/scheme/prefix/
-- env_var or username) is stored beside the credential row so orchestration
-- can list credentials and compute front-door interception hosts without KEK
-- access. The token value stays KEK-sealed in platform_credential_material.
-- Binding fields are fixed at creation.
--
-- Compatible: adding a nullable column is transparent to older binaries that
-- never create bound credentials. Rollback is forward-only
-- (docs/dev/DATABASE-MIGRATIONS.md).

ALTER TABLE public.platform_credentials
    ADD COLUMN bound_binding jsonb;

ALTER TABLE public.platform_credentials
    ADD CONSTRAINT platform_credentials_bound_binding_check CHECK (
        (provider = 'bound') = (bound_binding IS NOT NULL)
        AND (
            bound_binding IS NULL
            OR (
                authentication_kind = 'access_token'
                AND jsonb_typeof(bound_binding) = 'object'
                AND octet_length(bound_binding::text) <= 4096
            )
        )
    );
