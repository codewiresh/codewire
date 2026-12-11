use super::{CatalogPlanView, NANO_EUR_PER_CENT, euro_text};

impl CatalogPlanView {
    /// Plan price as the Billing Catalog table displays it: USD currency for
    /// priced and free plans, or "Contact us" for contact-us / legacy `-1`
    /// custom-pricing plans.
    pub(crate) fn price_display(&self) -> String {
        if self.is_contact_us || self.price_cents < 0 {
            "Contact us".to_owned()
        } else {
            euro_text(i64::from(self.price_cents) * NANO_EUR_PER_CENT)
        }
    }

    /// Plan limits as the Billing Catalog table displays them, replacing the
    /// `-1` unlimited sentinel with "Unlimited".
    pub(crate) fn limits_display(&self) -> String {
        format!(
            "{} · {} · {}",
            catalog_limit_text(self.max_concurrent_ws, "concurrent", "Unlimited concurrent"),
            catalog_limit_text(self.max_team_members, "members", "Unlimited members"),
            catalog_limit_text(self.storage_gb, "GB", "Unlimited storage"),
        )
    }
}

fn catalog_limit_text(value: i32, unit: &str, unlimited: &str) -> String {
    if value < 0 {
        unlimited.to_owned()
    } else {
        format!("{value} {unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::CatalogPlanView;

    fn sample_plan(
        price_cents: i32,
        is_contact_us: bool,
        max_concurrent_ws: i32,
        max_team_members: i32,
        storage_gb: i32,
    ) -> CatalogPlanView {
        CatalogPlanView {
            resource_type: "org".to_owned(),
            plan_key: "sample".to_owned(),
            display_name: "Sample".to_owned(),
            price_cents,
            included_devs: 0,
            max_concurrent_ws,
            max_team_members,
            storage_gb,
            is_contact_us,
            is_admin_only: false,
            included_cpu_hours: 0,
            included_mem_gb_hours: 0,
            included_disk_gb_hours: 0,
            cpu_overage_cents: 0.0,
            mem_overage_cents: 0.0,
            disk_overage_cents: 0.0,
            archived: false,
        }
    }

    #[test]
    fn price_display_formats_usd_and_contact_us_plans() {
        assert_eq!(
            sample_plan(19_900, false, 25, 15, 250).price_display(),
            "$199.00"
        );
        assert_eq!(
            sample_plan(4_900, false, 5, 1, 50).price_display(),
            "$49.00"
        );
        assert_eq!(
            sample_plan(1_999, false, 5, 1, 50).price_display(),
            "$19.99"
        );
        assert_eq!(sample_plan(5, false, 5, 1, 50).price_display(), "$0.05");
        assert_eq!(sample_plan(0, false, 5, 1, 50).price_display(), "$0.00");
        assert_eq!(
            sample_plan(-1, true, -1, -1, -1).price_display(),
            "Contact us"
        );
        assert_eq!(
            sample_plan(0, true, -1, -1, -1).price_display(),
            "Contact us"
        );
        assert_eq!(
            sample_plan(-1, false, -1, -1, -1).price_display(),
            "Contact us"
        );
    }

    #[test]
    fn limits_display_formats_finite_and_unlimited_sentinels() {
        assert_eq!(
            sample_plan(19_900, false, 25, 15, 250).limits_display(),
            "25 concurrent · 15 members · 250 GB"
        );
        assert_eq!(
            sample_plan(49_900, false, 100, -1, 1_000).limits_display(),
            "100 concurrent · Unlimited members · 1000 GB"
        );
        assert_eq!(
            sample_plan(0, false, -1, -1, 0).limits_display(),
            "Unlimited concurrent · Unlimited members · 0 GB"
        );
        assert_eq!(
            sample_plan(-1, true, -1, -1, -1).limits_display(),
            "Unlimited concurrent · Unlimited members · Unlimited storage"
        );
    }
}
