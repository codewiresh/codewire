-- Nested KVM access requests and per-sandbox nested KVM opt-in flag.
--
-- 1. public.environments.nested_kvm: per-sandbox opt-in boolean (DEFAULT false)
--    so approved organizations opt into nested KVM per sandbox instead of
--    forcing every sandbox onto nested KVM.
-- 2. public.nested_kvm_access_requests: self-serve organization access request
--    queue reviewed by global administrators (pending | approved | denied | revoked).
--
-- Compatible: purely additive column (DEFAULT false) and new table/indexes;
-- older binaries ignore both and fail closed.
--
-- Rollback:
--   DROP TABLE IF EXISTS public.nested_kvm_access_requests;
--   ALTER TABLE public.environments DROP COLUMN nested_kvm;

ALTER TABLE public.environments
    ADD COLUMN nested_kvm boolean DEFAULT false NOT NULL;

CREATE TABLE public.nested_kvm_access_requests (
    id text DEFAULT (gen_random_uuid())::text NOT NULL,
    org_id text NOT NULL,
    requester_user_id text,
    reason text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    reviewer_user_id text,
    review_note text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reviewed_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT nested_kvm_access_requests_pkey PRIMARY KEY (id),
    CONSTRAINT nested_kvm_access_requests_org_id_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT nested_kvm_access_requests_requester_user_id_fkey
        FOREIGN KEY (requester_user_id) REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT nested_kvm_access_requests_reviewer_user_id_fkey
        FOREIGN KEY (reviewer_user_id) REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT nested_kvm_access_requests_reason_check
        CHECK (char_length(btrim(reason)) BETWEEN 1 AND 2000),
    CONSTRAINT nested_kvm_access_requests_review_note_check
        CHECK (review_note IS NULL OR char_length(review_note) <= 2000),
    CONSTRAINT nested_kvm_access_requests_status_check
        CHECK (status = ANY (ARRAY[
            'pending'::text,
            'approved'::text,
            'denied'::text,
            'revoked'::text
        ]))
);

CREATE UNIQUE INDEX nested_kvm_access_requests_one_pending_per_org_uidx
    ON public.nested_kvm_access_requests USING btree (org_id)
    WHERE status = 'pending'::text;

CREATE INDEX nested_kvm_access_requests_org_created_idx
    ON public.nested_kvm_access_requests USING btree (org_id, created_at DESC);

CREATE INDEX nested_kvm_access_requests_status_created_idx
    ON public.nested_kvm_access_requests USING btree (status, created_at DESC);
