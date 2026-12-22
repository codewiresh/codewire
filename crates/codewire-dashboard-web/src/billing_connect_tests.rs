use askama::Template as _;
use axum::http::HeaderValue;
use codewire_proto::codewire::console::v1::{GetBillingOverviewResponse, SavedPaymentMethod};

use crate::billing_connect::*;
use crate::{
    state::AppState,
    templates::OrganizationBillingTemplate,
    view::{DashboardView, OrganizationContext, OrganizationRow},
};

type BillingOutage = (&'static str, fn(&mut BillingPageView), &'static str);

fn dashboard_view() -> DashboardView {
    DashboardView {
        account_id: "synthetic-account".to_owned(),
        user_name: "Dashboard User".into(),
        csrf_token: Default::default(),
        is_admin: false,
        organizations: Vec::new(),
        has_organizations: false,
        organization_navigation_unavailable: false,
        new_organization_url: "/organizations/new/".into(),
        settings_url: "/settings/".into(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_can_admin: false,
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
        selected_organization_artifacts: false,
        selected_organization_mesh_inbox: false,
        selected_organization_otel_export: false,
        sandboxes: Vec::new(),
        recent_sandboxes: Vec::new(),
        sandbox_rail_available: false,
        sandbox_rail_loading: false,
        sandbox_total: 0,
        sandbox_running: 0,
        sandbox_stopped: 0,
        sandbox_attention: 0,
        provisioned_cpu_millicores: 0,
        provisioned_memory_mb: 0,
        provisioned_disk_gb: 0,
        sidebar_collapsed: false,
        support_mailto: String::new(),
        updates_enabled: false,
        updates_active: false,
        i18n: Default::default(),
    }
}

#[test]
fn stripe_redirects_fail_closed() {
    assert_eq!(
        safe_stripe_url("https://checkout.stripe.com/session/test".into()),
        "https://checkout.stripe.com/session/test"
    );
    for unsafe_url in [
        "http://checkout.stripe.com/session",
        "https://stripe.com.evil.test/session",
        "https://user:password@billing.stripe.com/session",
        "javascript:alert(1)",
    ] {
        assert!(safe_stripe_url(unsafe_url.into()).is_empty());
    }
}

#[test]
fn money_formatting_is_bounded_and_currency_aware() {
    assert_eq!(money(1234, "usd"), "$12.34");
    assert_eq!(money(-50, "eur"), "-€0.50");
    assert_eq!(money(-50, ""), "-$0.50");
    assert_eq!(money(50, "gbp"), "0.50 GBP");
}

#[test]
fn top_up_amounts_are_euros_between_five_and_a_thousand() {
    assert_eq!(top_up_cents("20"), Some(2000));
    assert_eq!(top_up_cents(" 7.5 "), Some(750));
    assert_eq!(top_up_cents("1000"), Some(100_000));
    for invalid in ["", "4.99", "1000.01", "20.", "1e3", "-20", "20,00", "abc"] {
        assert_eq!(top_up_cents(invalid), None, "{invalid:?}");
    }
    assert_eq!(top_up_euros(2000), "20");
    assert_eq!(top_up_euros(750), "7.50");
}

#[test]
fn plan_card_summary_renders_max_pro_and_payg_views() {
    let max_overview = GetBillingOverviewResponse {
        plan: "max".into(),
        status: "active".into(),
        plan_price_cents: 10_000,
        allowance_granted_nano_usd: 250_000_000_000,
        allowance_drawn_nano_usd: 72_500_000_000,
        max_vcpu: 16,
        max_memory_gib: 32,
        max_concurrent_sandboxes: -1,
        auto_top_up_enabled: true,
        auto_top_up_cents: 2_000,
        ..Default::default()
    };
    let summary = plan_card_summary(&max_overview, "Visa •••• 4242");
    assert!(summary.has_plan);
    assert!(summary.plan_is_active);
    assert_eq!(summary.plan_title, "Max Plan");
    assert_eq!(summary.plan_status_label, "Active");
    assert_eq!(summary.plan_status_tone, "success");
    assert!(summary.plan_price_line.contains("$100 / month"));
    assert!(summary.plan_price_line.contains("Visa •••• 4242"));
    assert_eq!(
        summary.plan_limits_line,
        "Unlimited concurrent sandboxes (16 vCPU / 32 GB max)."
    );
    assert!(summary.has_allowance);
    assert_eq!(summary.allowance_used, "$72.50");
    assert_eq!(summary.allowance_granted, "$250.00");
    assert_eq!(summary.allowance_remaining, "$177.50");
    assert_eq!(summary.allowance_percent, 29);
    assert_eq!(summary.auto_top_up_summary, "On · $20");

    let payg_overview = GetBillingOverviewResponse {
        plan: "payg".into(),
        status: "active".into(),
        max_vcpu: 8,
        max_memory_gib: 16,
        max_concurrent_sandboxes: 10,
        ..Default::default()
    };
    let payg = plan_card_summary(&payg_overview, "");
    assert!(payg.has_plan);
    assert_eq!(payg.plan_title, "Pay as you go");
    assert!(!payg.has_allowance);
    assert_eq!(payg.plan_price_line, "$0 / month · Pay per second");
    assert_eq!(
        payg.plan_limits_line,
        "Up to 10 concurrent sandboxes (8 vCPU / 16 GB max)."
    );
    assert_eq!(payg.auto_top_up_summary, "Off");

    let ultra_overview = GetBillingOverviewResponse {
        plan: "ultra".into(),
        status: "active".into(),
        plan_price_cents: 50_000,
        max_vcpu: 16,
        max_memory_gib: 32,
        max_concurrent_sandboxes: -1,
        allowance_granted_nano_usd: 1_250_000_000_000,
        allowance_drawn_nano_usd: 250_000_000_000,
        ..Default::default()
    };
    let ultra = plan_card_summary(&ultra_overview, "Visa •••• 4242");
    assert!(ultra.has_plan);
    assert_eq!(ultra.plan_title, "Ultra Plan");
    assert!(ultra.plan_price_line.contains("$500 / month"));
    assert_eq!(
        ultra.plan_limits_line,
        "Unlimited concurrent sandboxes (16 vCPU / 32 GB max)."
    );
    assert!(ultra.has_allowance);
    assert_eq!(ultra.allowance_granted, "$1250.00");
    assert_eq!(ultra.allowance_remaining, "$1000.00");
    assert_eq!(ultra.allowance_percent, 20);
}

#[test]
fn plan_card_summary_marks_inactive_statuses_non_active_without_allowance() {
    for (status, expected_label) in [
        ("canceled", "Canceled"),
        ("unpaid", "Unpaid"),
        ("incomplete", "Incomplete"),
        ("incomplete_expired", "Incomplete"),
        ("paused", "Paused"),
        ("", "Inactive"),
        ("mystery_status", "Inactive"),
    ] {
        let overview = GetBillingOverviewResponse {
            plan: "pro".into(),
            status: status.into(),
            plan_price_cents: 4_000,
            allowance_granted_nano_usd: 100_000_000_000,
            allowance_drawn_nano_usd: 25_000_000_000,
            max_vcpu: 8,
            max_memory_gib: 16,
            max_concurrent_sandboxes: 10,
            ..Default::default()
        };
        let summary = plan_card_summary(&overview, "");
        assert!(summary.has_plan, "{status}");
        assert!(!summary.plan_is_active, "{status}");
        assert_eq!(summary.plan_status_label, expected_label, "{status}");
        assert_eq!(summary.plan_status_tone, "warning", "{status}");
        assert!(!summary.has_allowance, "{status}");
        assert_eq!(summary.allowance_percent, 0, "{status}");
    }

    let past_due = plan_card_summary(
        &GetBillingOverviewResponse {
            plan: "pro".into(),
            status: "past_due".into(),
            allowance_granted_nano_usd: 100_000_000_000,
            ..Default::default()
        },
        "",
    );
    assert!(past_due.plan_is_active);
    assert!(past_due.has_allowance);
    assert_eq!(past_due.plan_status_label, "Past due");
    assert_eq!(past_due.plan_status_tone, "warning");
}

#[test]
fn switch_plan_dialog_allows_resubscribing_when_plan_inactive() {
    let mut active_pro = credit_view(true);
    active_pro.has_plan = true;
    active_pro.plan_is_active = true;
    active_pro.plan_key = "pro".into();
    active_pro.plan_title = "Pro Plan".into();
    let active_html = render(&active_pro);
    assert!(active_html.contains("disabled>Current</button>"));
    assert!(!active_html.contains(">Choose Pro</button>"));

    let mut canceled_pro = active_pro;
    canceled_pro.plan_is_active = false;
    let canceled_html = render(&canceled_pro);
    assert!(!canceled_html.contains("disabled>Current</button>"));
    assert!(canceled_html.contains(">Choose Pro</button>"));
}

fn test_organization() -> OrganizationContext {
    OrganizationContext::from_row(&OrganizationRow {
        id: "org-test".into(),
        name: "Test organization".into(),
        slug: "test".into(),
        billing_plan: "none".into(),
        role: "Owner",
        can_admin: true,
        url: "/test/".into(),
        joined: String::new(),
        only_owner: false,
        agent_chat: false,
        automations: false,
        gvisor_environments: false,
        tailscale: false,
        cloud_activation_pending: false,
        assistant_channels: false,
        artifacts: false,
        mesh_inbox: false,
        otel_export: false,
    })
}

fn render(billing: &BillingPageView) -> String {
    OrganizationBillingTemplate {
        view: &dashboard_view(),
        organization: &test_organization(),
        billing,
        active_tab: "billing",
    }
    .render()
    .expect("render billing")
}

fn credit_view(has_payment_method: bool) -> BillingPageView {
    BillingPageView {
        billing_enabled: true,
        can_manage: true,
        has_payment_method,
        cards_available: true,
        card_key: "pk_test_synthetic".into(),
        credit_balance: "$4.20".into(),
        auto_top_up_enabled: true,
        auto_top_up_euros: "20".into(),
        top_up_choices: top_up_choices(2000),
        add_credit_request: "add-credit-request-synthetic".into(),
        csrf_token: "csrf".into(),
        ..Default::default()
    }
}

/// One of the page's parts, from its opening tag to the next `</section>`.
fn part<'a>(body: &'a str, opening: &str) -> &'a str {
    let start = body.find(opening).unwrap_or_else(|| panic!("{opening}"));
    let end = start + body[start..].find("</section>").unwrap();
    &body[start..end]
}

#[test]
fn billing_reads_balance_cards_top_up_add_credit_then_invoices() {
    let body = render(&BillingPageView {
        runway: "About 2 days at current use".into(),
        ..credit_view(true)
    });
    let order: Vec<usize> = [
        r#"<section class="cw-section cw-plan-card" aria-labelledby="plan-heading">"#,
        r#"<h2 id="payment-methods-heading" class="cw-section-title">Payment methods</h2>"#,
        r#"<h2 id="top-up-heading" class="cw-section-title">Automatic top-up</h2>"#,
        r#"<h2 id="add-credit-heading" class="cw-section-title">Add credit</h2>"#,
        r#"<h2 id="invoices-heading" class="cw-section-title">Invoices</h2>"#,
        r#"<h2 id="usage-heading" class="cw-section-title">Sandbox Usage</h2>"#,
    ]
    .iter()
    .map(|part| body.find(part).unwrap_or_else(|| panic!("{part}")))
    .collect();
    assert!(order.is_sorted(), "{order:?}");
    assert!(body.contains("No plan selected"));
    assert!(body.contains("Choose a plan"));
    assert!(body.contains("$4.20"));
    assert!(body.contains(r#"<p class="cw-muted">About 2 days at current use</p>"#));
    // Add card is on the payment methods section.
    assert!(body.contains(
        r#"<button class="cw-button" type="button" data-dialog-open="add-card-dialog">Add card</button>"#
    ));
    // The stack re-renders itself when the credit changes (#4762).
    assert!(body.contains(
        r#"hx-get="/test/_fragments/billing" hx-trigger="codewire:live:credit from:body, codewire:live:resync from:body""#
    ));
    // No seat or trial language is left, and no hosted setup.
    for retired in [
        "trial",
        "Trial",
        "seat",
        "_actions/setup",
        "_actions/portal",
        "Manage in Stripe",
    ] {
        assert!(!body.contains(retired), "{retired}");
    }
}

#[test]
fn automatic_top_up_is_one_line_with_its_card_and_amount() {
    let mut view = credit_view(true);
    view.default_card = "Visa •••• 4242".into();
    let on = render(&view);
    let line = part(
        &on,
        r#"<section class="cw-section" aria-labelledby="top-up-heading">"#,
    );
    assert!(line.contains(r#"action="/test/billing/_actions/auto-top-up""#));
    assert!(line.contains(
        r#"<input class="cw-switch" type="checkbox" role="switch" id="top-up-enabled" name="enabled" value="true" aria-describedby="top-up-help" data-submit-on-change checked>"#
    ));
    assert!(line.contains("Charge Visa •••• 4242 when the balance reaches $0"));
    assert!(
        line.contains(r#"aria-label="About automatic top-up" data-field-help-trigger>i</button>"#)
    );
    for (euros, selected) in [("10", ""), ("20", " selected"), ("50", ""), ("100", "")] {
        assert!(
            line.contains(&format!(
                r#"<option value="{euros}"{selected}>${euros}</option>"#
            )),
            "{euros}"
        );
    }
    // No card yet: the setting shows, ready for the first card, and its
    // help says saving one charges at once when the balance is empty.
    let mut none = credit_view(false);
    none.balance_empty = true;
    none.credit_balance = "$0.00".into();
    let none = render(&none);
    let line = part(
        &none,
        r#"<section class="cw-section" aria-labelledby="top-up-heading">"#,
    );
    assert!(line.contains("Charge your card when the balance reaches $0"));
    assert!(line.contains("Starts when you save a card. With the balance at $0.00, saving the card charges $20 at once."));
    assert!(!line.contains("disabled"));
    // An amount of its own is offered beside the presets.
    let choices = top_up_choices(2_500);
    assert_eq!(
        choices
            .iter()
            .map(|choice| choice.euros.as_str())
            .collect::<Vec<_>>(),
        ["10", "20", "25", "50", "100"]
    );
    assert!(choices[2].selected);
}

#[test]
fn card_save_charges_immediately_defers_for_waiting_pending_plan_and_pro_allowance() {
    let base = || GetBillingOverviewResponse {
        billing_enabled: true,
        credit_balance_nano_eur: 0,
        ..Default::default()
    };

    // Waiting activation and reserved pending_plan never charge on card save.
    assert!(!card_save_charges_immediately(
        &GetBillingOverviewResponse {
            cloud_activation_pending: true,
            ..base()
        }
    ));
    assert!(!card_save_charges_immediately(
        &GetBillingOverviewResponse {
            pending_plan: "pro".into(),
            ..base()
        }
    ));

    // Active Pro with remaining allowance or awaiting initial allowance does not charge.
    assert!(!card_save_charges_immediately(
        &GetBillingOverviewResponse {
            plan: "pro".into(),
            status: "active".into(),
            allowance_granted_nano_usd: 100_000_000_000,
            allowance_drawn_nano_usd: 10_000_000_000,
            ..base()
        }
    ));
    assert!(!card_save_charges_immediately(
        &GetBillingOverviewResponse {
            plan: "pro".into(),
            status: "active".into(),
            allowance_granted_nano_usd: 0,
            ..base()
        }
    ));

    // Incomplete Pro subscription at $0 does not charge.
    assert!(!card_save_charges_immediately(
        &GetBillingOverviewResponse {
            plan: "pro".into(),
            status: "incomplete".into(),
            ..base()
        }
    ));

    // Active PAYG at $0 or Pro with exhausted allowance and $0 credit DOES charge.
    assert!(card_save_charges_immediately(&GetBillingOverviewResponse {
        plan: "payg".into(),
        status: "active".into(),
        ..base()
    }));
    assert!(card_save_charges_immediately(&GetBillingOverviewResponse {
        plan: "pro".into(),
        status: "active".into(),
        allowance_granted_nano_usd: 100_000_000_000,
        allowance_drawn_nano_usd: 100_000_000_000,
        ..base()
    }));
}

#[test]
fn add_card_names_the_charge_only_when_the_balance_is_empty() {
    let mut empty = credit_view(false);
    empty.balance_empty = true;
    empty.credit_balance = "$0.00".into();
    let body = render(&empty);
    let dialog = &body[body
        .find(r#"<dialog class="cw-dialog" id="add-card-dialog""#)
        .unwrap()..];
    let dialog = &dialog[..dialog.find("</dialog>").unwrap()];
    assert!(dialog.contains(r#"<div class="cw-card-element" data-card-element></div>"#));
    assert!(dialog.contains(
        r#"<input class="cw-switch" type="checkbox" role="switch" id="add-card-top-up" name="top_up" value="true" checked"#
    ));
    assert!(dialog.contains("<strong>Your balance is $0.00, so saving charges"));
    assert!(dialog.contains(r#"data-card-submit data-card-pays>Save card</button>"#));
    let funded = render(&credit_view(true));
    let dialog = &funded[funded.find(r#"id="add-card-dialog""#).unwrap()..];
    let dialog = &dialog[..dialog.find("</dialog>").unwrap()];
    assert!(dialog.contains("Nothing is charged now."));
    assert!(dialog.contains(r#"data-card-submit>Save card</button>"#));
    // The card form's script, its endpoints and Stripe.js's address; the
    // script fetches Stripe only once a card form opens.
    assert!(
        funded.contains(r#"<script src="/assets/codewire/billing-cards-v1.js" defer></script>"#)
    );
    assert!(funded.contains(r#"data-card-begin="/test/billing/_actions/card-setup""#));
    // The key the form mounts with, before any SetupIntent exists.
    assert!(funded.contains(r#"data-card-key="pk_test_synthetic""#));
    assert!(funded.contains(r#"data-card-finish="/test/billing/_actions/card-setup/finish""#));
    assert!(!funded.contains(r#"<script src="https://js.stripe.com"#));
}

#[test]
fn add_credit_offers_chips_other_and_pay() {
    let body = render(&credit_view(true));
    let add = part(
        &body,
        r#"<section class="cw-section" aria-labelledby="add-credit-heading">"#,
    );
    assert!(add.contains(
        r#"<form class="cw-add-credit" method="post" action="/test/billing/_actions/add-credit" aria-labelledby="add-credit-heading" data-add-credit>"#
    ));
    assert!(
        add.contains(
            r#"<input type="hidden" name="request" value="add-credit-request-synthetic">"#
        )
    );
    for (value, checked) in [("50", ""), ("100", " checked"), ("250", ""), ("500", "")] {
        assert!(add.contains(&format!(
            r#"<label class="cw-toggle-chip"><input class="cw-radio" type="radio" name="choice" value="{value}"{checked}><span>${value}</span></label>"#
        )), "{value}");
    }
    assert!(add.contains(r#"placeholder="Other $" data-add-credit-other>"#));
    // Without script the button says what it does without an amount.
    assert!(add.contains(
        r#"<button class="cw-button" type="submit" data-add-credit-submit data-umami-event="billing-add-credit-click">Pay</button>"#
    ));
    assert!(!add.contains("data-card-form"));
    // With no card yet, Stripe's form opens under it in the page.
    let none = render(&credit_view(false));
    let add = part(
        &none,
        r#"<section class="cw-section" aria-labelledby="add-credit-heading">"#,
    );
    assert!(add.contains(r#"data-add-credit data-add-credit-new-card="add-credit-card">"#));
    assert!(
        add.contains(r#"<div class="cw-card-form" id="add-credit-card" data-card-form hidden>"#)
    );
    assert!(add.contains("The card is saved for next time."));
}

#[test]
fn add_credit_and_cards_are_only_for_those_who_manage_a_charged_organization() {
    for (name, view) in [
        (
            "member",
            BillingPageView {
                can_manage: false,
                ..credit_view(true)
            },
        ),
        (
            "unmetered",
            BillingPageView {
                unmetered: true,
                ..credit_view(true)
            },
        ),
        (
            "billing off",
            BillingPageView {
                billing_enabled: false,
                ..credit_view(true)
            },
        ),
    ] {
        let body = render(&view);
        assert!(!body.contains("add-credit"), "{name}");
        assert!(!body.contains("auto-top-up"), "{name}");
    }
    let member = render(&BillingPageView {
        can_manage: false,
        ..credit_view(true)
    });
    assert!(!member.contains("add-card-dialog"));
    assert!(!member.contains("billing-cards-v1.js"));
    assert!(member.contains("No card yet. An owner or admin can add one."));
    let unmetered = render(&BillingPageView {
        unmetered: true,
        ..credit_view(true)
    });
    assert!(unmetered.contains("not charged for compute"));
    assert!(!unmetered.contains("cw-balance-head"));
}

fn card(brand: &str, exp_month: i32, exp_year: i32) -> PaymentCardView {
    PaymentCardView::new(
        &codewire_proto::codewire::console::v1::PaymentCard {
            brand: brand.into(),
            last4: "4242".into(),
            exp_month,
            exp_year,
            ..Default::default()
        },
        time::Date::from_calendar_date(2026, time::Month::November, 11).unwrap(),
    )
}

#[test]
fn a_card_reads_by_brand_and_expires_after_its_month() {
    assert_eq!(
        card("visa", 11, 2026),
        PaymentCardView {
            brand: "Visa",
            last4: "4242".into(),
            expiry: "11/2026".into(),
            expired: false,
        }
    );
    assert!(card("visa", 10, 2026).expired);
    assert!(card("visa", 12, 2025).expired);
    assert!(!card("visa", 1, 2027).expired);
    assert_eq!(card("mastercard", 3, 2030).expiry, "03/2030");
    for (code, name) in [
        ("amex", "American Express"),
        ("mastercard", "Mastercard"),
        ("diners", "Diners Club"),
        ("unionpay", "UnionPay"),
        ("unknown", "Card"),
        ("", "Card"),
        ("<visa>", "Card"),
    ] {
        assert_eq!(card_brand_name(code), name, "{code}");
    }
}

fn saved(id: &str, brand: &str, last4: &str, default: bool, index: usize) -> SavedCardView {
    SavedCardView::new(
        &SavedPaymentMethod {
            id: id.into(),
            card: codewire_proto::codewire::console::v1::PaymentCard {
                brand: brand.into(),
                last4: last4.into(),
                exp_month: 8,
                exp_year: 2028,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        },
        if default { id } else { "" },
        index,
        time::Date::from_calendar_date(2026, time::Month::November, 11).unwrap(),
    )
    .unwrap()
}

#[test]
fn saved_cards_show_the_default_and_a_menu_to_change_or_remove_one() {
    let billing = BillingPageView {
        cards: vec![
            saved("pm_visa", "visa", "4242", true, 0),
            saved("pm_mc", "mastercard", "5454", false, 1),
        ],
        default_card: "Visa •••• 4242".into(),
        ..credit_view(true)
    };
    let body = render(&billing);
    let list = part(
        &body,
        r#"<section class="cw-section" aria-labelledby="payment-methods-heading">"#,
    );
    assert!(list.contains(
        r#"<p class="cw-badge-row"><strong>Visa</strong> <span class="cw-mono"><span aria-hidden="true">•••• </span><span class="cw-sr-only">ending in </span>4242</span><span class="cw-badge" data-tone="info">Default</span></p>"#
    ));
    assert!(list.contains(r#"<p class="cw-muted">Expires 08/2028</p>"#));
    assert!(list.contains(r#"aria-label="Actions for Visa ending in 4242""#));
    // Make default is offered only for a card that isn't the default.
    assert_eq!(list.matches(">Make default</button>").count(), 1);
    assert!(list.contains(r#"<input type="hidden" name="payment_method" value="pm_mc"><button class="cw-menu-item" type="submit" role="menuitem">Make default</button>"#));
    assert!(list.contains(r#"action="/test/billing/_actions/cards/default""#));
    // Removing says what changes.
    assert!(list.contains(r#"<h2 id="remove-card-0-title">Remove Visa •••• 4242?</h2>"#));
    assert!(list.contains(
        "It's your default card. Your most recently added other card becomes the default"
    ));
    assert!(list.contains(r#"action="/test/billing/_actions/cards/remove""#));
    let only = render(&BillingPageView {
        cards: vec![saved("pm_visa", "visa", "4242", true, 0)],
        ..credit_view(true)
    });
    assert!(only.contains("Automatic top-up stops until you add another card."));
    // A member sees the cards and no actions.
    let member = render(&BillingPageView {
        can_manage: false,
        ..billing
    });
    let list = part(
        &member,
        r#"<section class="cw-section" aria-labelledby="payment-methods-heading">"#,
    );
    assert!(list.contains("4242"));
    assert!(!list.contains("<button") && !list.contains("<form"));
    // Billing couldn't list them: said, and Add card still works.
    let down = render(&BillingPageView {
        cards_available: false,
        ..credit_view(true)
    });
    assert!(down.contains("Saved cards are temporarily unavailable. Adding a card still works."));
    assert!(down.contains(r#"data-dialog-open="add-card-dialog""#));
}

#[test]
fn the_signup_credit_reads_as_euros_and_none_is_silent() {
    assert_eq!(signup_credit_text(0), None);
    assert_eq!(signup_credit_text(-1), None);
    assert_eq!(signup_credit_text(10_000_000_000).as_deref(), Some("$10"));
    assert_eq!(signup_credit_text(7_500_000_000).as_deref(), Some("$7.50"));
    assert_eq!(signup_credit_text(10_000_000).as_deref(), Some("$0.01"));
}

#[test]
fn the_pricing_page_promises_a_signup_credit_only_while_there_is_one() {
    use askama::Template;

    let render = |signup_credit: Option<&str>| {
        crate::templates::PricingTemplate {
            public_origin: "https://codewire.sh".into(),
            signup_credit: signup_credit.map(str::to_owned),
            rates: Some(crate::public_rates::fixture_rates()),
            i18n: Default::default(),
            csrf_token: Default::default(),
        }
        .render()
        .unwrap()
    };
    let off = render(None);
    for promise in ["of compute", "sign up", "$50 "] {
        assert!(!off.contains(promise), "{promise}");
    }
    assert!(off.contains(
        "<p class=\"pricing-plan-copy\">Pay per second only while your sandboxes run, with zero billing while idle. Card required.</p>"
    ));
    assert!(off.contains("<h2 id=\"access-title\">Start building.</h2>"));
    assert!(off.contains("Local sandboxes are always free."));

    let on = render(Some("$20"));
    assert!(on.contains(
        "Add a card to unlock $20 free compute credit, then pay per second only while your sandboxes run, with zero billing while idle."
    ));
    assert!(!on.contains("no card required"));
    assert!(!on.contains("Card required."));
    assert!(on.contains("Start with $20 of free compute<svg"));
    assert!(on.contains("<h2 id=\"access-title\">Add a card to unlock $20 free compute.</h2>"));
    assert!(on.contains(
        "Local sandboxes are always free. Add a card to unlock $20 free compute credit in the cloud ($0 charged when you save your first card)."
    ));
}

#[test]
fn optional_outages_keep_credit_and_payment_controls() {
    let organization = test_organization();
    let outages: [BillingOutage; 3] = [
        (
            "usage",
            |billing| billing.usage_available = false,
            "Usage is temporarily unavailable",
        ),
        (
            "invoices",
            |billing| billing.invoices_available = false,
            "Invoice history is temporarily unavailable",
        ),
        (
            "events",
            |billing| billing.events_available = false,
            "Recent billing activity is temporarily unavailable",
        ),
    ];

    for (name, inject, notice) in outages {
        let mut billing = BillingPageView {
            billing_enabled: true,
            can_manage: true,
            credit_balance: "$42.50".into(),
            usage_available: true,
            invoices_available: true,
            events_available: true,
            cards_available: true,
            csrf_token: "csrf".into(),
            ..Default::default()
        };
        inject(&mut billing);
        let body = OrganizationBillingTemplate {
            view: &dashboard_view(),
            organization: &organization,
            billing: &billing,
            active_tab: "billing",
        }
        .render()
        .expect("render degraded billing");

        assert!(body.contains(notice), "{name}");
        assert!(body.contains("$42.50"), "{name}");
        assert!(body.contains("/test/billing/_actions/card-setup"), "{name}");
        assert!(!body.contains("upstream-sensitive-detail"), "{name}");
    }
}

/// Billing's per-address card-setup cap counts the hop the dashboard sends
/// (#4901): the page request's last hop, which the edge wrote, as the
/// call's only `X-Forwarded-For`, on BeginCardSetup and no other call.
#[tokio::test]
async fn only_begin_card_setup_carries_the_edge_hop_never_the_browser_chain() {
    use std::sync::{Arc, Mutex};

    use axum::{Router, body::Body, http::header, response::Response, routing::any};
    use buffa::Message as _;
    use codewire_proto::codewire::console::v1::BeginCardSetupResponse;

    type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let seen: Seen = Arc::default();
    let captured = seen.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let captured = captured.clone();
        async move {
            let path = request.uri().path().to_owned();
            let forwarded = request
                .headers()
                .get_all("x-forwarded-for")
                .iter()
                .map(|value| value.to_str().unwrap().to_owned())
                .reduce(|all, next| format!("{all} | {next}"));
            captured.lock().unwrap().push((path.clone(), forwarded));
            let body = if path.ends_with("/BeginCardSetup") {
                BeginCardSetupResponse {
                    client_secret: "seti_synthetic_secret".into(),
                    ..Default::default()
                }
                .encode_to_vec()
            } else {
                Vec::new()
            };
            Response::builder()
                .header(header::CONTENT_TYPE, "application/proto")
                .body(Body::from(body))
                .unwrap()
        }
    }));
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let state = AppState::new(crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: "https://app.example.test".into(),
        api_origin: origin.parse().unwrap(),
        credential_origin: origin.parse().unwrap(),
        identity_origin_string: origin.clone(),
        browser_api_origin: origin.clone(),
        billing_origin: origin.parse().unwrap(),
        docs_root: Default::default(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    });
    let cookie = HeaderValue::from_static("codewire.session_token=synthetic");
    // The browser wrote its own entries; the edge appended the last one.
    let mut page = axum::http::HeaderMap::new();
    page.insert(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.66, 192.0.2.1, 203.0.113.7"),
    );
    let hop = codewire_server_core::client_address::forwarded_client_hop(&page);
    let choice = || CardSetupChoice {
        auto_top_up_enabled: true,
        auto_top_up_cents: 2_000,
        credit_cents: None,
    };
    let secret = begin_card_setup(&state, cookie.clone(), hop, "org-1".into(), choice())
        .await
        .unwrap();
    assert_eq!(secret, "seti_synthetic_secret");
    // No hop at all sends none, for billing to refuse.
    begin_card_setup(&state, cookie.clone(), None, "org-1".into(), choice())
        .await
        .unwrap();
    set_default_card(&state, cookie, "org-1".into(), "pm_1".into())
        .await
        .unwrap();
    server.abort();

    let seen = seen.lock().unwrap();
    let begin = "/codewire.console.v1.BillingService/BeginCardSetup";
    assert_eq!(
        *seen,
        [
            (begin.to_owned(), Some("203.0.113.7".to_owned())),
            (begin.to_owned(), None),
            (
                "/codewire.console.v1.BillingService/SetDefaultPaymentMethod".to_owned(),
                None
            ),
        ]
    );
}

#[test]
fn sandbox_start_counts_positive_credit_as_ready_to_create() {
    let overview = |has_payment_method, credit_balance_nano_eur| GetBillingOverviewResponse {
        billing_enabled: true,
        unmetered: false,
        has_payment_method,
        credit_balance_nano_eur,
        ..Default::default()
    };

    // (a) No card + 0 credit (or negative) -> needs a card.
    let no_card = sandbox_start_from_overview(&overview(false, 0));
    assert!(!no_card.has_payment_method);
    assert!(!no_card.can_launch_cloud);
    let negative = sandbox_start_from_overview(&overview(false, -10_000_000));
    assert!(!negative.has_payment_method);
    assert!(!negative.can_launch_cloud);

    // (b) No card + positive credit balance -> ready to create a cloud sandbox,
    //     but NEVER reported as having a saved payment method.
    let credit_only = sandbox_start_from_overview(&overview(false, 25_000_000_000));
    assert!(!credit_only.has_payment_method);
    assert!(credit_only.can_launch_cloud);

    // (c) Saved card + 0 credit -> ready to create a cloud sandbox AND has payment method.
    let card_only = sandbox_start_from_overview(&overview(true, 0));
    assert!(card_only.has_payment_method);
    assert!(card_only.can_launch_cloud);
}

#[test]
fn reserved_cpu_allowed_gates_payg_and_allows_paid_or_unmetered_plans() {
    let overview = |plan: &str, status: &str, unmetered: bool| GetBillingOverviewResponse {
        billing_enabled: true,
        unmetered,
        plan: plan.to_owned(),
        status: status.to_owned(),
        ..Default::default()
    };

    assert!(!reserved_cpu_allowed_of(&overview("payg", "active", false)));
    assert!(!reserved_cpu_allowed_of(&overview("none", "none", false)));
    assert!(!reserved_cpu_allowed_of(&overview("", "", false)));
    assert!(!reserved_cpu_allowed_of(&overview(
        "pro", "canceled", false
    )));

    for plan in ["pro", "max", "ultra"] {
        for status in ["active", "trialing", "past_due"] {
            assert!(
                reserved_cpu_allowed_of(&overview(plan, status, false)),
                "{plan}/{status} should allow Reserved CPU"
            );
        }
    }

    assert!(reserved_cpu_allowed_of(&overview("none", "none", true)));
    assert!(reserved_cpu_allowed_of(&GetBillingOverviewResponse {
        billing_enabled: false,
        plan: "payg".to_owned(),
        status: "active".to_owned(),
        ..Default::default()
    }));
}

#[test]
fn overview_onboarding_plan_done_prompts_uncarded_default_payg_without_blocking_cloud_create() {
    // Real `codewire-billing/src/overview.rs` shape: default active payg
    // reports `active_subscriptions = 1` even with no saved payment method.
    let default_payg_with_signup_credit = GetBillingOverviewResponse {
        billing_enabled: true,
        unmetered: false,
        plan: "payg".to_owned(),
        status: "active".to_owned(),
        has_payment_method: false,
        active_subscriptions: 1,
        pending_plan: String::new(),
        credit_balance_nano_eur: 3_000_000_000,
        ..Default::default()
    };

    // Onboarding Step 2 must still prompt uncarded default-payg orgs
    // regardless of whether `active_subscriptions` is 1 or 0.
    assert!(!overview_onboarding_plan_done(
        &default_payg_with_signup_credit
    ));
    assert!(!overview_onboarding_plan_done(
        &GetBillingOverviewResponse {
            active_subscriptions: 0,
            ..default_payg_with_signup_credit.clone()
        }
    ));
    // Cloud Sandbox creation and account home must NOT treat default-payg as plan-gated.
    assert!(overview_has_active_plan(&default_payg_with_signup_credit));
    assert_eq!(
        overview_plan_gate_state(&default_payg_with_signup_credit),
        None
    );
    let start = sandbox_start_from_overview(&default_payg_with_signup_credit);
    assert!(start.has_active_plan);
    assert!(!start.has_payment_method);
    assert!(start.can_launch_cloud);

    // PAYG with a saved card on file satisfies Step 2.
    let payg_with_card = GetBillingOverviewResponse {
        has_payment_method: true,
        ..default_payg_with_signup_credit.clone()
    };
    assert!(overview_onboarding_plan_done(&payg_with_card));

    // Paid / unlimited plans (active/trialing/past_due), pending plans,
    // non-payg active subscriptions, unmetered, and billing-disabled orgs
    // all satisfy Step 2.
    for plan in ["pro", "max", "ultra", "unlimited"] {
        for status in ["active", "trialing", "past_due"] {
            let paid = GetBillingOverviewResponse {
                billing_enabled: true,
                plan: plan.to_owned(),
                status: status.to_owned(),
                ..Default::default()
            };
            assert!(
                overview_onboarding_plan_done(&paid),
                "{plan}/{status} should mark onboarding plan done"
            );
        }
    }
    assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
        pending_plan: "pro".to_owned(),
        ..default_payg_with_signup_credit.clone()
    }));
    assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
        plan: String::new(),
        active_subscriptions: 1,
        ..default_payg_with_signup_credit.clone()
    }));
    assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
        unmetered: true,
        ..default_payg_with_signup_credit.clone()
    }));
    assert!(overview_onboarding_plan_done(&GetBillingOverviewResponse {
        billing_enabled: false,
        ..default_payg_with_signup_credit.clone()
    }));

    // Canceled / inactive plans with no active subscription still need Step 2.
    assert!(!overview_onboarding_plan_done(
        &GetBillingOverviewResponse {
            billing_enabled: true,
            plan: "pro".to_owned(),
            status: "canceled".to_owned(),
            has_payment_method: true,
            active_subscriptions: 0,
            ..Default::default()
        }
    ));
}
