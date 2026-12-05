-- Host-bound Docker/OCI registry credential metadata (#5967).
--
-- Non-secret registry binding metadata (registry_hosts, username, optional
-- token_endpoint, optional display preset) is stored beside the credential row
-- so orchestration can list credentials and compute front-door interception
-- hosts without KEK access. The password/token stays KEK-sealed in
-- platform_credential_material. Binding fields are fixed at creation.
--
-- Compatible: adding a nullable column is transparent to older binaries that
-- never create registry credentials. Rollback is forward-only
-- (docs/dev/DATABASE-MIGRATIONS.md).

ALTER TABLE public.platform_credentials
    ADD COLUMN registry_binding jsonb;

ALTER TABLE public.platform_credentials
    ADD CONSTRAINT platform_credentials_registry_binding_check CHECK (
        (provider = 'registry') = (registry_binding IS NOT NULL)
        AND (
            registry_binding IS NULL
            OR (
                authentication_kind = 'access_token'
                AND jsonb_typeof(registry_binding) = 'object'
                AND octet_length(registry_binding::text) <= 4096
            )
        )
    );
