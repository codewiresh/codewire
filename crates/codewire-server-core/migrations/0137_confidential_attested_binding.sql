-- Persist the SHA-256 digest of the per-boot Trustee-released
-- WorkspaceBindingService (:8087) binding secret for confidential SEV-SNP
-- environments so binding authenticates via attested proof instead of
-- Kubernetes TokenReview. Raw secret bytes are never stored in PostgreSQL.

ALTER TABLE confidential_storage_keys
    ADD COLUMN IF NOT EXISTS binding_secret_sha256 TEXT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'confidential_storage_keys_binding_secret_sha256_check'
    ) THEN
        ALTER TABLE confidential_storage_keys
            ADD CONSTRAINT confidential_storage_keys_binding_secret_sha256_check
            CHECK (
                binding_secret_sha256 IS NULL
                OR binding_secret_sha256 ~ '^[0-9a-f]{64}$'
            );
    END IF;
END $$;
