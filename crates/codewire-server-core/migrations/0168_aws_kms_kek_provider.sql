-- Allow the explicit `aws-kms` KEK provider for self-hosted EKS deployments
-- (#6706). Tenant-secret tables keep each provider bound strictly to its own
-- wrapped_dek prefix (`vault:vN:...`, `local:vN:...`, or `aws-kms:vN:...`)
-- with matching key_version and room for AWS KMS 6,144-byte CiphertextBlobs.
-- Credential-service tables allow `openbao-transit` and `aws-kms` (never
-- `local-keyring`).

ALTER TABLE public.tenant_secret_deks
    DROP CONSTRAINT tenant_secret_deks_provider_check,
    DROP CONSTRAINT tenant_secret_deks_wrapped_shape_check,
    ADD CONSTRAINT tenant_secret_deks_provider_check
        CHECK ((provider = ANY (ARRAY['openbao-transit'::text, 'local-keyring'::text, 'aws-kms'::text]))),
    ADD CONSTRAINT tenant_secret_deks_wrapped_shape_check
        CHECK (
            (length(wrapped_dek) >= 12)
            AND (length(wrapped_dek) <= 8224)
            AND (
                ((provider = 'openbao-transit'::text) AND (wrapped_dek ~ '^vault:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))
                OR ((provider = 'local-keyring'::text) AND (wrapped_dek ~ '^local:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))
                OR ((provider = 'aws-kms'::text) AND (wrapped_dek ~ '^aws-kms:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))
            )
            AND (split_part(wrapped_dek, ':'::text, 2) = ('v'::text || (key_version)::text))
        );

ALTER TABLE public.tenant_secret_kek_canary
    DROP CONSTRAINT tenant_secret_kek_canary_provider_check,
    DROP CONSTRAINT tenant_secret_kek_canary_wrapped_shape_check,
    ADD CONSTRAINT tenant_secret_kek_canary_provider_check
        CHECK ((provider = ANY (ARRAY['openbao-transit'::text, 'local-keyring'::text, 'aws-kms'::text]))),
    ADD CONSTRAINT tenant_secret_kek_canary_wrapped_shape_check
        CHECK (
            (length(expected_authority_id) >= 1)
            AND (length(expected_authority_id) <= 255)
            AND (expected_authority_id ~ '^[A-Za-z0-9_.:-]+$'::text)
            AND (length(wrapped_dek) >= 12)
            AND (length(wrapped_dek) <= 8224)
            AND (
                ((provider = 'openbao-transit'::text) AND (wrapped_dek ~ '^vault:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))
                OR ((provider = 'local-keyring'::text) AND (wrapped_dek ~ '^local:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))
                OR ((provider = 'aws-kms'::text) AND (wrapped_dek ~ '^aws-kms:v[1-9][0-9]*:[A-Za-z0-9+/]+={0,2}$'::text))
            )
            AND (split_part(wrapped_dek, ':'::text, 2) = ('v'::text || (key_version)::text))
        );

ALTER TABLE public.platform_credential_material
    DROP CONSTRAINT platform_credential_material_kek_provider_check,
    ADD CONSTRAINT platform_credential_material_kek_provider_check
        CHECK ((kek_provider = ANY (ARRAY['openbao-transit'::text, 'aws-kms'::text])));

ALTER TABLE public.platform_credential_refresh_material
    DROP CONSTRAINT platform_credential_refresh_material_kek_provider_check,
    ADD CONSTRAINT platform_credential_refresh_material_kek_provider_check
        CHECK ((kek_provider = ANY (ARRAY['openbao-transit'::text, 'aws-kms'::text])));

ALTER TABLE public.platform_interception_cas
    DROP CONSTRAINT platform_interception_cas_kek_provider_check,
    ADD CONSTRAINT platform_interception_cas_kek_provider_check
        CHECK ((kek_provider = ANY (ARRAY['openbao-transit'::text, 'aws-kms'::text])));

ALTER TABLE public.platform_placeholder_keys
    DROP CONSTRAINT platform_placeholder_keys_kek_provider_check,
    ADD CONSTRAINT platform_placeholder_keys_kek_provider_check
        CHECK ((kek_provider = ANY (ARRAY['openbao-transit'::text, 'aws-kms'::text])));

ALTER TABLE public.platform_local_placeholder_roots
    DROP CONSTRAINT platform_local_placeholder_roots_kek_provider_check,
    ADD CONSTRAINT platform_local_placeholder_roots_kek_provider_check
        CHECK ((kek_provider = ANY (ARRAY['openbao-transit'::text, 'aws-kms'::text])));
