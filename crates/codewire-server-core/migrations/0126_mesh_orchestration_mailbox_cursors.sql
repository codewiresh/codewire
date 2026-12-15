-- Multi-agent orchestration passive mailbox routing metadata and explicit
-- self-inbox acknowledgement cursors (#7785, Phase 2).
--
-- Metadata-only invariant preserved: neither message text, reply text, nor
-- metadata key/value entries are ever persisted in PostgreSQL.

ALTER TABLE public.mesh_agent_messages
    DROP CONSTRAINT mesh_agent_messages_delivery_check,
    ADD CONSTRAINT mesh_agent_messages_delivery_check
        CHECK ((delivery = ANY (ARRAY['managed'::text, 'terminal'::text, 'mailbox'::text]))),
    ADD COLUMN report_status text NOT NULL DEFAULT 'unspecified'::text,
    ADD CONSTRAINT mesh_agent_messages_report_status_check
        CHECK ((report_status = ANY (ARRAY[
            'unspecified'::text,
            'done'::text,
            'blocked'::text,
            'waiting'::text,
            'progress'::text,
            'failed'::text
        ]))),
    ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY;

CREATE INDEX mesh_agent_messages_target_seq_idx
    ON public.mesh_agent_messages (to_peer_id, seq DESC);

CREATE TABLE public.mesh_inbox_cursors (
    org_id text NOT NULL,
    environment_id text NOT NULL,
    scope text NOT NULL,
    acked_through_seq bigint NOT NULL DEFAULT 0,
    acked_message_ids text[] NOT NULL DEFAULT '{}'::text[],
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT mesh_inbox_cursors_pkey PRIMARY KEY (org_id, environment_id, scope),
    CONSTRAINT mesh_inbox_cursors_org_fkey FOREIGN KEY (org_id)
        REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT mesh_inbox_cursors_scope_check
        CHECK ((length(scope) >= 1 AND length(scope) <= 128)),
    CONSTRAINT mesh_inbox_cursors_acked_seq_check
        CHECK ((acked_through_seq >= 0)),
    CONSTRAINT mesh_inbox_cursors_acked_ids_check
        CHECK ((cardinality(acked_message_ids) <= 2048))
);
