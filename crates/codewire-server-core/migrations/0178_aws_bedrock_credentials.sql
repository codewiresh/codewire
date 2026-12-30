-- AWS Bedrock static IAM access-key credentials (Phase 1).
--
-- Extends platform_credentials.authentication_kind with 'aws_access_key' for
-- the 'anthropic' provider. The validated commercial AWS Bedrock region is
-- stored in account_hint so orchestration and the credential broker can bind
-- bedrock-runtime.<region>.amazonaws.com without KEK access, while the AWS
-- key pair stays KEK-sealed in platform_credential_material.
--
-- Compatible: relaxing a CHECK constraint to admit a new authentication_kind
-- value is transparent to older binaries that never create 'aws_access_key'
-- rows. Rollback is forward-only (docs/dev/DATABASE-MIGRATIONS.md).

ALTER TABLE public.platform_credentials
    DROP CONSTRAINT platform_credentials_authentication_kind_check;

ALTER TABLE public.platform_credentials
    ADD CONSTRAINT platform_credentials_authentication_kind_check CHECK (
        authentication_kind = ANY (
            ARRAY[
                'oauth'::text,
                'api_key'::text,
                'access_token'::text,
                'github_app'::text,
                'ssh_key'::text,
                'claude_sign_in'::text,
                'aws_access_key'::text
            ]
        )
    );

ALTER TABLE public.platform_credentials
    ADD CONSTRAINT platform_credentials_aws_access_key_check CHECK (
        authentication_kind <> 'aws_access_key'::text
        OR (provider = 'anthropic'::text AND account_hint IS NOT NULL)
    );
