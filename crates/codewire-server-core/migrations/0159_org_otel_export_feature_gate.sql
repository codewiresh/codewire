-- Per-organization opt-in gate for Organization OpenTelemetry export (`/{slug}/opentelemetry/`, #8418).
--
-- Compatible: additive column (DEFAULT false) only; older code ignores it and
-- fails closed with OpenTelemetry export disabled.
-- Rollback:
--   ALTER TABLE public.organizations DROP COLUMN otel_export_enabled;

ALTER TABLE public.organizations
    ADD COLUMN otel_export_enabled boolean DEFAULT false NOT NULL;
