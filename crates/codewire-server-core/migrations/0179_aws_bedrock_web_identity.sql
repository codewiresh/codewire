-- Keyless AWS Bedrock SPIFFE/OIDC web-identity credentials (Phase 2).
--
-- Extends platform_credentials.authentication_kind with 'aws_web_identity' for
-- the 'anthropic' provider. The validated commercial AWS Bedrock region is
-- stored in account_hint so orchestration and the credential broker can bind
-- bedrock-runtime.<region>.amazonaws.com without KEK access, while the non-secret
-- IAM role ARN and STS session duration are stored in platform_credential_material.
--
-- Compatible: relaxing a CHECK constraint to admit a new authentication_kind
-- value is transparent to older binaries that never create 'aws_web_identity'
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
                'aws_access_key'::text,
                'aws_web_identity'::text
            ]
        )
    );

ALTER TABLE public.platform_credentials
    ADD CONSTRAINT platform_credentials_aws_web_identity_check CHECK (
        authentication_kind <> 'aws_web_identity'::text
        OR (provider = 'anthropic'::text AND account_hint IS NOT NULL)
    );
