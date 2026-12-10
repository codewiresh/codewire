-- Mesh Network peer access policies and metadata-only cross-environment agent
-- message routing ledger (#7478).
--
-- Message bodies and reply text are NEVER stored in PostgreSQL; only routing
-- metadata and SHA-256 request fingerprints are persisted here.

CREATE TABLE public.mesh_network_policies (
    org_id text NOT NULL,
    network_id text NOT NULL,
    peer_access text NOT NULL DEFAULT 'managed'::text,
    updated_by_user_id text NOT NULL,
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT mesh_network_policies_pkey PRIMARY KEY (org_id, network_id),
    CONSTRAINT mesh_network_policies_org_fkey FOREIGN KEY (org_id)
        REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT mesh_network_policies_network_id_check
        CHECK ((network_id ~ '^[A-Za-z0-9_-]{1,128}$'::text)),
    CONSTRAINT mesh_network_policies_peer_access_check
        CHECK ((peer_access = ANY (ARRAY['ports'::text, 'managed'::text, 'commands'::text])))
);

ALTER TABLE public.environment_mesh_attachments
    ADD COLUMN network_access text,
    ADD CONSTRAINT environment_mesh_attachments_network_access_check
        CHECK ((network_access IS NULL OR network_access = ANY (ARRAY['ports'::text, 'managed'::text, 'commands'::text])));

CREATE TABLE public.mesh_agent_messages (
    message_id text NOT NULL,
    request_id text NOT NULL,
    org_id text NOT NULL,
    network_id text NOT NULL,
    from_peer_id text,
    from_peer_name text NOT NULL DEFAULT ''::text,
    from_user_id text NOT NULL,
    from_session_id text NOT NULL DEFAULT ''::text,
    to_peer_id text NOT NULL,
    to_peer_name text NOT NULL,
    to_session_id text NOT NULL,
    to_session_name text NOT NULL DEFAULT ''::text,
    to_driver_id text NOT NULL DEFAULT ''::text,
    delivery text NOT NULL,
    state text NOT NULL,
    fingerprint_sha256 text NOT NULL,
    reply_to_message_id text,
    hop_count integer NOT NULL DEFAULT 0,
    notify_sender_session text NOT NULL DEFAULT ''::text,
    reply_delivered_at timestamp with time zone,
    error_reason text NOT NULL DEFAULT ''::text,
    created_at timestamp with time zone NOT NULL DEFAULT now(),
    settled_at timestamp with time zone,
    CONSTRAINT mesh_agent_messages_pkey PRIMARY KEY (message_id),
    CONSTRAINT mesh_agent_messages_org_fkey FOREIGN KEY (org_id)
        REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT mesh_agent_messages_from_peer_fkey FOREIGN KEY (from_peer_id)
        REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT mesh_agent_messages_to_peer_fkey FOREIGN KEY (to_peer_id)
        REFERENCES public.environments(id) ON DELETE CASCADE,
    CONSTRAINT mesh_agent_messages_network_id_check
        CHECK ((network_id ~ '^[A-Za-z0-9_-]{1,128}$'::text)),
    CONSTRAINT mesh_agent_messages_delivery_check
        CHECK ((delivery = ANY (ARRAY['managed'::text, 'terminal'::text]))),
    CONSTRAINT mesh_agent_messages_state_check
        CHECK ((state = ANY (ARRAY['accepted'::text, 'running'::text, 'completed'::text, 'error'::text, 'interrupted'::text, 'unknown'::text]))),
    CONSTRAINT mesh_agent_messages_fingerprint_check
        CHECK ((fingerprint_sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT mesh_agent_messages_hop_count_check
        CHECK ((hop_count >= 0 AND hop_count <= 16))
);

CREATE UNIQUE INDEX mesh_agent_messages_idempotency_idx
    ON public.mesh_agent_messages (org_id, COALESCE(from_peer_id, from_user_id), request_id);

CREATE INDEX mesh_agent_messages_in_flight_idx
    ON public.mesh_agent_messages (from_peer_id, to_peer_id)
    WHERE state = ANY (ARRAY['accepted'::text, 'running'::text]);

CREATE INDEX mesh_agent_messages_rate_idx
    ON public.mesh_agent_messages (from_peer_id, created_at DESC)
    WHERE from_peer_id IS NOT NULL;

CREATE INDEX mesh_agent_messages_target_idx
    ON public.mesh_agent_messages (to_peer_id, created_at DESC);
