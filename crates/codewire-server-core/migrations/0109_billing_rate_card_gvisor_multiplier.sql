-- Store each rate card's gVisor compute (CPU + memory) multiplier in basis
-- points (0..=10000; default 5000 = 50% off compute, persistent disk stays at
-- full rate) so platform administrators can adjust gVisor pricing alongside
-- unit rates without code deployments.
--
-- Compatible: adding a column with a constant default rewrites no rows, and
-- older code that does not read it keeps working.
--
-- Rollback: drop the gvisor_compute_multiplier_bps column (which drops its
-- CHECK constraint) to restore the 0108 schema fingerprint.
ALTER TABLE ONLY public.billing_rate_cards
    ADD COLUMN gvisor_compute_multiplier_bps integer DEFAULT 5000 NOT NULL,
    ADD CONSTRAINT billing_rate_cards_gvisor_compute_multiplier_check
        CHECK (gvisor_compute_multiplier_bps >= 0 AND gvisor_compute_multiplier_bps <= 10000);
