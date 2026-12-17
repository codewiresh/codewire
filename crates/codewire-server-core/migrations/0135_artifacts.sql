-- Codewire Artifacts control-plane schema (#8074; docs/dev/ARTIFACTS.md):
-- per-organization opt-in gate, artifacts, and immutable version rows.
--
-- Compatible: additive column (DEFAULT false) and additive tables/indexes only;
-- older code ignores them and fails closed with Artifacts disabled.
-- Rollback:
--   DROP INDEX public.artifact_versions_source_env_idx;
--   DROP INDEX public.artifact_versions_org_state_idx;
--   DROP INDEX public.artifact_versions_committed_idx;
--   DROP INDEX public.artifacts_org_creator_idx;
--   DROP INDEX public.artifacts_org_updated_idx;
--   DROP TABLE public.artifact_versions;
--   DROP TABLE public.artifacts;
--   ALTER TABLE public.organizations DROP COLUMN artifacts_enabled;

ALTER TABLE public.organizations
    ADD COLUMN artifacts_enabled boolean DEFAULT false NOT NULL;

CREATE TABLE public.artifacts (
    id text NOT NULL,
    org_id text NOT NULL,
    creator_user_id text NOT NULL,
    title text NOT NULL,
    visibility text DEFAULT 'private' NOT NULL,
    latest_version integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT artifacts_pkey PRIMARY KEY (id),
    CONSTRAINT artifacts_org_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT artifacts_creator_fkey
        FOREIGN KEY (creator_user_id) REFERENCES public.users(id),
    CONSTRAINT artifacts_visibility_check
        CHECK (visibility IN ('private', 'org_members')),
    CONSTRAINT artifacts_latest_version_nonneg
        CHECK (latest_version >= 0)
);

CREATE INDEX artifacts_org_updated_idx
    ON public.artifacts (org_id, updated_at DESC)
    WHERE deleted_at IS NULL AND latest_version > 0;

CREATE INDEX artifacts_org_creator_idx
    ON public.artifacts (org_id, creator_user_id);

CREATE TABLE public.artifact_versions (
    id text NOT NULL,
    artifact_id text NOT NULL,
    org_id text NOT NULL,
    version_number integer NOT NULL,
    state text NOT NULL,
    filename text NOT NULL,
    content_type text NOT NULL,
    render_kind text NOT NULL,
    size_bytes bigint DEFAULT 0 NOT NULL,
    sha256 text DEFAULT '' NOT NULL,
    object_key text NOT NULL,
    source_environment_id text,
    source_environment_name text,
    source_session_id text,
    publisher_label text DEFAULT '' NOT NULL,
    created_by_user_id text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    committed_at timestamp with time zone,
    CONSTRAINT artifact_versions_pkey PRIMARY KEY (id),
    CONSTRAINT artifact_versions_artifact_fkey
        FOREIGN KEY (artifact_id) REFERENCES public.artifacts(id) ON DELETE CASCADE,
    CONSTRAINT artifact_versions_org_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT artifact_versions_creator_fkey
        FOREIGN KEY (created_by_user_id) REFERENCES public.users(id),
    CONSTRAINT artifact_versions_artifact_version_key
        UNIQUE (artifact_id, version_number),
    CONSTRAINT artifact_versions_object_key_key
        UNIQUE (object_key),
    CONSTRAINT artifact_versions_version_pos
        CHECK (version_number >= 1),
    CONSTRAINT artifact_versions_state_check
        CHECK (state IN ('uploading', 'committed', 'aborted')),
    CONSTRAINT artifact_versions_render_kind_check
        CHECK (render_kind IN ('markdown', 'image', 'download')),
    CONSTRAINT artifact_versions_size_nonneg
        CHECK (size_bytes >= 0),
    CONSTRAINT artifact_versions_committed_at_check
        CHECK ((state = 'committed') = (committed_at IS NOT NULL))
);

CREATE INDEX artifact_versions_committed_idx
    ON public.artifact_versions (artifact_id, version_number DESC)
    WHERE state = 'committed';

CREATE INDEX artifact_versions_org_state_idx
    ON public.artifact_versions (org_id, state);

CREATE INDEX artifact_versions_source_env_idx
    ON public.artifact_versions (source_environment_id, created_at DESC)
    WHERE state = 'committed' AND source_environment_id IS NOT NULL;
