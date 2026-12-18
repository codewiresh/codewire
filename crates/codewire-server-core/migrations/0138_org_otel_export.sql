-- Organization-level OpenTelemetry (OTLP/HTTP) export control-plane schema:
-- per-organization endpoint, per-signal toggles, cursor/delivery/circuit-breaker
-- state, OpenBao-Transit-wrapped encrypted custom headers, and an audit_logs
-- partial index for leader log tailing (#7761).
--
-- Compatible: additive tables and indexes only; older code ignores them.
-- Rollback:
--   DROP INDEX public.idx_audit_logs_org_timestamp;
--   DROP INDEX public.org_otel_configs_enabled_idx;
--   DROP TABLE public.org_otel_headers;
--   DROP TABLE public.org_otel_configs;

CREATE TABLE public.org_otel_configs (
    org_id text NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    endpoint_url text NOT NULL,
    metrics_enabled boolean DEFAULT true NOT NULL,
    traces_enabled boolean DEFAULT true NOT NULL,
    logs_enabled boolean DEFAULT true NOT NULL,
    logs_sandbox_cursor_at timestamp with time zone,
    logs_sandbox_cursor_id text,
    logs_org_cursor_at timestamp with time zone,
    logs_org_cursor_id text,
    last_delivery_at timestamp with time zone,
    last_success_at timestamp with time zone,
    last_error_at timestamp with time zone,
    last_http_status integer,
    last_error_code text,
    last_error_summary text,
    consecutive_failures integer DEFAULT 0 NOT NULL,
    circuit_open_until timestamp with time zone,
    created_by text,
    updated_by text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT org_otel_configs_pkey PRIMARY KEY (org_id),
    CONSTRAINT org_otel_configs_org_fkey
        FOREIGN KEY (org_id) REFERENCES public.organizations(id) ON DELETE CASCADE,
    CONSTRAINT org_otel_configs_created_by_fkey
        FOREIGN KEY (created_by) REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT org_otel_configs_updated_by_fkey
        FOREIGN KEY (updated_by) REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT org_otel_configs_endpoint_url_check
        CHECK (
            char_length(endpoint_url) BETWEEN 9 AND 512
            AND endpoint_url LIKE 'https://%'
        ),
    CONSTRAINT org_otel_configs_last_http_status_check
        CHECK (
            last_http_status IS NULL
            OR (last_http_status BETWEEN 100 AND 599)
        ),
    CONSTRAINT org_otel_configs_last_error_code_check
        CHECK (
            last_error_code IS NULL
            OR char_length(last_error_code) <= 64
        ),
    CONSTRAINT org_otel_configs_last_error_summary_check
        CHECK (
            last_error_summary IS NULL
            OR char_length(last_error_summary) <= 256
        ),
    CONSTRAINT org_otel_configs_consecutive_failures_check
        CHECK (consecutive_failures >= 0)
);

CREATE INDEX org_otel_configs_enabled_idx
    ON public.org_otel_configs (org_id)
    WHERE enabled = true;

CREATE TABLE public.org_otel_headers (
    org_id text NOT NULL,
    header_name text NOT NULL,
    header_name_lower text NOT NULL,
    dek_id text NOT NULL,
    scope text DEFAULT 'org'::text NOT NULL,
    ciphertext bytea NOT NULL,
    nonce bytea NOT NULL,
    format smallint DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT org_otel_headers_pkey PRIMARY KEY (org_id, header_name_lower),
    CONSTRAINT org_otel_headers_config_fkey
        FOREIGN KEY (org_id) REFERENCES public.org_otel_configs(org_id) ON DELETE CASCADE,
    CONSTRAINT org_otel_headers_dek_scope_fkey
        FOREIGN KEY (dek_id, scope, org_id)
        REFERENCES public.tenant_secret_deks(dek_id, scope, scope_id),
    CONSTRAINT org_otel_headers_scope_check CHECK (scope = 'org'::text),
    CONSTRAINT org_otel_headers_name_length_check
        CHECK (octet_length(header_name) BETWEEN 1 AND 128),
    CONSTRAINT org_otel_headers_name_lower_check
        CHECK (
            header_name_lower = lower(header_name)
            AND octet_length(header_name_lower) BETWEEN 1 AND 128
        ),
    CONSTRAINT org_otel_headers_ciphertext_length_check
        CHECK (octet_length(ciphertext) BETWEEN 17 AND 4112),
    CONSTRAINT org_otel_headers_nonce_length_check
        CHECK (octet_length(nonce) = 12),
    CONSTRAINT org_otel_headers_format_check CHECK (format = 1)
);

CREATE INDEX idx_audit_logs_org_timestamp
    ON public.audit_logs (
        (COALESCE(metadata->>'organization_id', metadata->>'org_id')),
        "timestamp",
        id
    )
    WHERE COALESCE(metadata->>'organization_id', metadata->>'org_id') IS NOT NULL;
