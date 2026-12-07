-- Cache whether an organization has a saved Stripe payment method on file
-- (#7338) so sandbox creation rate-limit tier evaluation stays in PostgreSQL
-- with zero Stripe API calls on the create hot path.
--
-- Compatible: constant default NOT NULL column, no table rewrite on
-- Postgres 11+, ignored by older binaries. Rollback drops the column.

ALTER TABLE ONLY public.organizations
    ADD COLUMN has_payment_method boolean DEFAULT false NOT NULL;
