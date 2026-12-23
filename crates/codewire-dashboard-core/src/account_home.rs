//! The account home, "Welcome to Codewire" (owner, 2026-11-10): a Get started
//! checklist that ticks itself off from real state and goes away once all
//! three steps are done, then one card per organization the account belongs
//! to, with its balance, this month's usage, its running Sandboxes and the
//! last 24 hours of cost.
//!
//! The page renders its shell first; the checklist and the cards arrive in one
//! fragment. That fragment reads every organization at once, each read with
//! its own short deadline, so the cards wait for the slowest organization at
//! most that long and never one after another. An organization whose reads
//! fail still gets its card, without the figures it could not read.
//!
//! Everything below `overview` is a pure function of what was read and the
//! time, so each state is tested without the services.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderValue;

use crate::{
    admin_connect::{NANO_EUR_PER_CENT, euro_text},
    billing_connect::{self, BillingSummary, HourCost},
    environment_connect,
    state::AppState,
    usage_scale::{UsageScale, ZERO_Y},
    view::OrganizationRow,
};

/// How long the home waits for any one read of an organization.
const READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Organizations read at once; an account in more waits in turns of this many.
const CONCURRENT_ORGANIZATIONS: usize = 8;
const HOURS: i64 = 24;
const SECONDS_PER_HOUR: i64 = 3_600;
/// The chart's geometry, as on the Billing page: bars stand on the zero line
/// of the euro scale (`usage_scale`), at least 2 high when the hour cost
/// anything; each slot is 12 wide from x = 4.
const BAR_MIN: i64 = 2;
const SLOT_START: i64 = 4;
const SLOT_WIDTH: i64 = 12;

/// What the Sandbox list says of an organization: how many run now, and
/// whether it ever had one (destroyed ones included).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SandboxSummary {
    pub running: usize,
    pub ever: bool,
}

/// One organization's reads. `None` is a read that failed or ran out of time.
#[derive(Clone, Debug, Default)]
pub struct OrganizationReads {
    pub billing: Option<BillingSummary>,
    pub sandboxes: Option<SandboxSummary>,
    pub hourly: Option<Vec<HourCost>>,
}

#[derive(Debug, Default)]
pub struct AccountOverviewView {
    /// Shown until all three steps are done.
    pub get_started: Option<GetStartedView>,
    pub organizations: Vec<OrganizationCardView>,
    /// More than one card has a chart, all drawn on the same scale.
    pub shared_scale: bool,
    /// The euro scale every card's chart is drawn against; `None` when no
    /// hour of any card cost anything.
    pub scale: Option<UsageScale>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PaygPromptKind {
    /// PAYG + no card on file (non-dismissible).
    AddCard { bonus: Option<String> },
    /// PAYG + card on file (non-dismissible until upgraded).
    Upgrade {
        default_card: Option<String>,
        credit_balance: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct PaygPromptView {
    pub org_name: String,
    pub org_slug: String,
    pub can_admin: bool,
    pub billing_url: String,
    pub add_card_url: String,
    pub csrf_token: String,
    pub kind: PaygPromptKind,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GetStartedView {
    pub done: usize,
    pub cli: bool,
    pub card: bool,
    /// The card step is done because this organization pays for nothing.
    pub unmetered: bool,
    /// The card step is done because this organization has a positive credit
    /// balance without a saved card on file.
    pub credit_funded: bool,
    /// Live bonus text (e.g. "$20") when the org is on PAYG without a card
    /// and eligible for the card-added bonus.
    pub payg_card_bonus: Option<String>,
    pub sandbox: bool,
    /// The viewer can add the card; otherwise they are told who can.
    pub can_admin: bool,
    pub billing_url: String,
    pub add_card_url: String,
    pub new_sandbox_url: String,
}

#[derive(Debug)]
pub struct OrganizationCardView {
    pub name: String,
    pub slug: String,
    pub role: &'static str,
    /// Active plan badge ("Pay as you go", "Pro", "Max", "Ultra"), when metered.
    pub plan_label: Option<&'static str>,
    /// Contextual Pay as you go prompt rendered inside this organization's card.
    pub payg_prompt: Option<PaygPromptView>,
    /// `None` when the organization's billing or Sandboxes could not be read.
    pub stats: Option<CardStats>,
    /// The last 24 hours, when the organization has had a cloud Sandbox and
    /// its usage could be read.
    pub bars: Vec<UsageBar>,
    /// It has never had a cloud Sandbox: "No cloud usage yet."
    pub no_usage: bool,
    pub sandboxes_url: String,
    /// Owners and admins only.
    pub billing_url: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CardStats {
    pub balance: Balance,
    /// Two decimals, as `tile_euro_text` writes it.
    pub month: String,
    pub running: usize,
}

/// A card's balance tile: an amount, or ∞ for an organization that pays for
/// nothing (owner, 2026-11-13, #4464).
#[derive(Debug, PartialEq, Eq)]
pub enum Balance {
    Amount(String),
    Unlimited,
}

/// Money on the home's tiles: two decimals, never rounded up, and "< $0.01"
/// for an amount above zero but under a cent, so a value fits its tile on one
/// line (owner, 2026-11-13, #4464). The Billing page keeps exact amounts.
pub fn tile_euro_text(nano_eur: i64) -> String {
    match nano_eur {
        1..NANO_EUR_PER_CENT => "< $0.01".to_owned(),
        _ if nano_eur < 0 && nano_eur > -NANO_EUR_PER_CENT => "> -$0.01".to_owned(),
        _ => euro_text(nano_eur / NANO_EUR_PER_CENT * NANO_EUR_PER_CENT),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct UsageBar {
    pub x: i64,
    pub y: i64,
    pub height: i64,
    pub label: String,
}

/// Read every organization at once and build the home's checklist and cards.
/// `current` is the organization the checklist follows: the remembered one,
/// else the first.
pub async fn overview(
    state: &AppState,
    cookie: HeaderValue,
    cli_signed_in: bool,
    organizations: &[OrganizationRow],
    current: &str,
    csrf_token: String,
) -> AccountOverviewView {
    let mut reads = Vec::with_capacity(organizations.len());
    for batch in organizations.chunks(CONCURRENT_ORGANIZATIONS) {
        let mut tasks = tokio::task::JoinSet::new();
        for (index, organization) in batch.iter().enumerate() {
            let state = state.clone();
            let cookie = cookie.clone();
            let org_id = organization.id.clone();
            tasks.spawn(async move { (index, read(&state, cookie, &org_id).await) });
        }
        let mut batch_reads = vec![OrganizationReads::default(); batch.len()];
        while let Some(result) = tasks.join_next().await {
            if let Ok((index, organization_reads)) = result {
                batch_reads[index] = organization_reads;
            }
        }
        reads.extend(batch_reads);
    }
    let card_added_credit_nano_eur = billing_connect::card_added_credit_nano_eur(state).await;
    build_with_context(
        cli_signed_in,
        organizations,
        &reads,
        current,
        now(),
        card_added_credit_nano_eur,
        csrf_token,
    )
}

async fn read(state: &AppState, cookie: HeaderValue, org_id: &str) -> OrganizationReads {
    let (billing, sandboxes, hourly) = tokio::join!(
        tokio::time::timeout(
            READ_TIMEOUT,
            billing_connect::account_home_overview(state, cookie.clone(), org_id),
        ),
        // Destroyed Sandboxes too: the checklist asks whether the organization
        // ever had one, and the list keeps every Sandbox it ever created.
        tokio::time::timeout(
            READ_TIMEOUT,
            environment_connect::environments(state, cookie.clone(), org_id, true),
        ),
        tokio::time::timeout(
            READ_TIMEOUT,
            billing_connect::account_home_hourly(state, cookie, org_id),
        ),
    );
    OrganizationReads {
        billing: billing.ok().and_then(Result::ok),
        sandboxes: sandboxes
            .ok()
            .and_then(Result::ok)
            .map(|rows| SandboxSummary {
                running: rows.iter().filter(|row| row.state == "running").count(),
                ever: !rows.is_empty(),
            }),
        hourly: hourly.ok().and_then(Result::ok),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// The checklist and the cards from what was read. `reads` lines up with
/// `organizations`.
pub fn build(
    cli_signed_in: bool,
    organizations: &[OrganizationRow],
    reads: &[OrganizationReads],
    current: &str,
    now: i64,
) -> AccountOverviewView {
    build_with_context(
        cli_signed_in,
        organizations,
        reads,
        current,
        now,
        0,
        String::new(),
    )
}

pub fn build_with_context(
    cli_signed_in: bool,
    organizations: &[OrganizationRow],
    reads: &[OrganizationReads],
    current: &str,
    now: i64,
    card_added_credit_nano_eur: i64,
    csrf_token: String,
) -> AccountOverviewView {
    let empty = OrganizationReads::default();
    let read_of = |index: usize| reads.get(index).unwrap_or(&empty);
    let current_index = organizations
        .iter()
        .position(|organization| organization.slug == current)
        .unwrap_or(0);
    let bonus_text = billing_connect::signup_credit_text(card_added_credit_nano_eur);
    let get_started = organizations.get(current_index).and_then(|organization| {
        let reads = read_of(current_index);
        let unmetered = reads
            .billing
            .as_ref()
            .is_some_and(|billing| !billing.metered);
        let has_card = reads
            .billing
            .as_ref()
            .is_some_and(|billing| billing.has_card);
        let has_credit = reads
            .billing
            .as_ref()
            .is_some_and(|billing| billing.balance_nano_eur > 0);
        let has_active_plan = reads
            .billing
            .as_ref()
            .is_some_and(|billing| billing.has_active_plan);
        let is_payg_no_card = reads.billing.as_ref().is_some_and(|billing| {
            billing.metered && billing.plan_key == "payg" && !billing.has_card
        });
        let payg_card_bonus = if is_payg_no_card
            && reads
                .billing
                .as_ref()
                .is_some_and(|billing| billing.card_added_credit_eligible)
        {
            bonus_text.clone()
        } else {
            None
        };
        let card = unmetered || has_active_plan;
        let credit_funded = !unmetered && has_active_plan && !has_card && has_credit;
        let sandbox = reads.sandboxes.is_some_and(|sandboxes| sandboxes.ever);
        let done = [cli_signed_in, card, sandbox]
            .into_iter()
            .filter(|step| *step)
            .count();
        (done < 3).then(|| GetStartedView {
            done,
            cli: cli_signed_in,
            card,
            unmetered,
            credit_funded,
            payg_card_bonus,
            sandbox,
            can_admin: organization.can_admin,
            billing_url: format!("/{}/billing/", organization.slug),
            add_card_url: format!("/{}/billing/?dialog=add-card", organization.slug),
            new_sandbox_url: format!("/{}/new/", organization.slug),
        })
    });

    // Every chart shares one scale, so the cards compare at a glance.
    let charts: Vec<Option<[i64; HOURS as usize]>> = organizations
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let reads = read_of(index);
            let ever = reads.sandboxes.is_some_and(|sandboxes| sandboxes.ever);
            reads
                .hourly
                .as_deref()
                .filter(|_| ever)
                .map(|hourly| last_day(hourly, now))
        })
        .collect();
    let scale = UsageScale::for_max(
        charts
            .iter()
            .flatten()
            .flat_map(|hours| hours.iter().copied())
            .max()
            .unwrap_or(0),
    );
    let shared_scale = charts.iter().flatten().count() > 1;
    let first_hour = now - now.rem_euclid(SECONDS_PER_HOUR) - (HOURS - 1) * SECONDS_PER_HOUR;

    let organizations = organizations
        .iter()
        .zip(charts)
        .enumerate()
        .map(|(index, (organization, chart))| {
            let reads = read_of(index);
            let stats = match (reads.billing.as_ref(), reads.sandboxes) {
                (Some(billing), Some(sandboxes)) => Some(CardStats {
                    balance: if billing.metered {
                        Balance::Amount(tile_euro_text(billing.balance_nano_eur))
                    } else {
                        Balance::Unlimited
                    },
                    month: tile_euro_text(billing.month_nano_eur),
                    running: sandboxes.running,
                }),
                _ => None,
            };
            let plan_label = reads.billing.as_ref().and_then(|billing| {
                if !billing.metered || !billing.has_active_plan {
                    return None;
                }
                match billing.plan_key.as_str() {
                    "payg" => Some("Pay as you go"),
                    "pro" => Some("Pro"),
                    "max" => Some("Max"),
                    "ultra" => Some("Ultra"),
                    _ => None,
                }
            });
            let payg_prompt = reads.billing.as_ref().and_then(|billing| {
                if !billing.metered || !billing.has_active_plan || billing.plan_key != "payg" {
                    return None;
                }
                let kind = if !billing.has_card {
                    PaygPromptKind::AddCard {
                        bonus: billing
                            .card_added_credit_eligible
                            .then(|| bonus_text.clone())
                            .flatten(),
                    }
                } else {
                    PaygPromptKind::Upgrade {
                        default_card: billing.default_card.clone(),
                        credit_balance: tile_euro_text(billing.balance_nano_eur),
                    }
                };
                Some(PaygPromptView {
                    org_name: organization.display_name().to_owned(),
                    org_slug: organization.slug.clone(),
                    can_admin: organization.can_admin,
                    billing_url: format!("/{}/billing/", organization.slug),
                    add_card_url: format!("/{}/billing/?dialog=add-card", organization.slug),
                    csrf_token: csrf_token.clone(),
                    kind,
                })
            });
            OrganizationCardView {
                name: organization.display_name().to_owned(),
                slug: organization.slug.clone(),
                role: organization.role,
                plan_label,
                payg_prompt,
                stats,
                bars: chart
                    .map(|hours| bars(&hours, scale.as_ref(), first_hour))
                    .unwrap_or_default(),
                no_usage: reads.sandboxes.is_some_and(|sandboxes| !sandboxes.ever),
                sandboxes_url: format!("/{}/", organization.slug),
                billing_url: organization
                    .can_admin
                    .then(|| format!("/{}/billing/", organization.slug)),
            }
        })
        .collect();
    AccountOverviewView {
        get_started,
        organizations,
        shared_scale,
        scale,
    }
}

/// The cost of each of the last 24 hours, oldest first, the current hour
/// last; an hour billing did not report cost nothing.
fn last_day(hourly: &[HourCost], now: i64) -> [i64; HOURS as usize] {
    let current_hour = now - now.rem_euclid(SECONDS_PER_HOUR);
    let mut hours = [0_i64; HOURS as usize];
    for entry in hourly {
        let hour = entry.hour - entry.hour.rem_euclid(SECONDS_PER_HOUR);
        let back = (current_hour - hour) / SECONDS_PER_HOUR;
        if (0..HOURS).contains(&back) {
            let slot = (HOURS - 1 - back) as usize;
            hours[slot] = hours[slot].saturating_add(entry.cost_nano_eur.max(0));
        }
    }
    hours
}

fn bars(
    hours: &[i64; HOURS as usize],
    scale: Option<&UsageScale>,
    first_hour: i64,
) -> Vec<UsageBar> {
    hours
        .iter()
        .enumerate()
        .map(|(slot, nano_eur)| {
            let height = match scale {
                Some(scale) if *nano_eur > 0 => scale.height(*nano_eur).max(BAR_MIN),
                _ => 0,
            };
            let hour =
                (first_hour + slot as i64 * SECONDS_PER_HOUR).rem_euclid(86_400) / SECONDS_PER_HOUR;
            UsageBar {
                x: SLOT_START + slot as i64 * SLOT_WIDTH,
                y: ZERO_Y - height,
                height,
                label: format!("{hour:02}:00 UTC, {}", euro_text(*nano_eur)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-10 15:20 UTC.
    const NOW: i64 = 1_794_324_000;

    fn organization(slug: &str, can_admin: bool) -> OrganizationRow {
        OrganizationRow {
            id: format!("id-{slug}"),
            name: slug.to_owned(),
            slug: slug.to_owned(),
            role: if can_admin { "Owner" } else { "Member" },
            can_admin,
            billing_plan: String::new(),
            url: format!("/{slug}/"),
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
        }
    }

    fn metered(has_card: bool) -> BillingSummary {
        BillingSummary {
            has_card,
            has_active_plan: has_card,
            plan_key: String::new(),
            card_added_credit_eligible: false,
            default_card: None,
            metered: true,
            balance_nano_eur: if has_card { 42_180_000_000 } else { 0 },
            month_nano_eur: 17_820_000_000,
        }
    }

    fn metered_with_balance(has_card: bool, balance_nano_eur: i64) -> BillingSummary {
        BillingSummary {
            has_card,
            has_active_plan: has_card,
            plan_key: String::new(),
            card_added_credit_eligible: false,
            default_card: None,
            metered: true,
            balance_nano_eur,
            month_nano_eur: 0,
        }
    }

    fn reads(
        billing: Option<BillingSummary>,
        sandboxes: Option<SandboxSummary>,
        hourly: Option<Vec<HourCost>>,
    ) -> OrganizationReads {
        OrganizationReads {
            billing,
            sandboxes,
            hourly,
        }
    }

    fn hour(back: i64, cents: i64) -> HourCost {
        HourCost {
            hour: NOW - NOW % 3_600 - back * 3_600,
            cost_nano_eur: cents * 10_000_000,
        }
    }

    const NEVER: SandboxSummary = SandboxSummary {
        running: 0,
        ever: false,
    };
    const RAN: SandboxSummary = SandboxSummary {
        running: 2,
        ever: true,
    };

    #[test]
    fn a_new_account_has_three_steps_to_do() {
        let view = build(
            false,
            &[organization("example-org", true)],
            &[reads(Some(metered(false)), Some(NEVER), Some(Vec::new()))],
            "",
            NOW,
        );
        let steps = view.get_started.expect("the checklist shows");
        assert_eq!(
            steps,
            GetStartedView {
                done: 0,
                cli: false,
                card: false,
                unmetered: false,
                credit_funded: false,
                payg_card_bonus: None,
                sandbox: false,
                can_admin: true,
                billing_url: "/example-org/billing/".into(),
                add_card_url: "/example-org/billing/?dialog=add-card".into(),
                new_sandbox_url: "/example-org/new/".into(),
            }
        );
        let card = &view.organizations[0];
        assert_eq!(
            card.stats,
            Some(CardStats {
                balance: Balance::Amount("$0.00".into()),
                month: "$17.82".into(),
                running: 0,
            })
        );
        assert!(card.no_usage, "never had a cloud Sandbox");
        assert!(card.bars.is_empty());
        assert_eq!(card.billing_url.as_deref(), Some("/example-org/billing/"));
    }

    /// Each step ticks itself off from its own source, and the card goes away
    /// at 3 of 3.
    #[test]
    fn each_step_ticks_itself_off_and_the_checklist_goes_at_three() {
        let one = [organization("example-org", true)];
        let at = |cli, billing, sandboxes| {
            build(
                cli,
                &one,
                &[reads(billing, sandboxes, Some(Vec::new()))],
                "example-org",
                NOW,
            )
            .get_started
        };
        let only_cli = at(true, Some(metered(false)), Some(NEVER)).unwrap();
        assert_eq!((only_cli.done, only_cli.cli), (1, true));
        let only_card = at(false, Some(metered(true)), Some(NEVER)).unwrap();
        assert_eq!((only_card.done, only_card.card), (1, true));
        let only_sandbox = at(false, Some(metered(false)), Some(RAN)).unwrap();
        assert_eq!((only_sandbox.done, only_sandbox.sandbox), (1, true));
        // A destroyed Sandbox still counts: the list includes it.
        let destroyed = SandboxSummary {
            running: 0,
            ever: true,
        };
        assert!(
            at(false, Some(metered(false)), Some(destroyed))
                .unwrap()
                .sandbox
        );
        assert_eq!(at(true, Some(metered(true)), Some(NEVER)).unwrap().done, 2);
        assert_eq!(at(true, Some(metered(true)), Some(RAN)), None);
        // A read that failed is not done; the step stays to do.
        let unread = at(true, None, None).unwrap();
        assert_eq!(
            (unread.done, unread.card, unread.sandbox),
            (1, false, false)
        );
    }

    /// The home's tiles show two decimals, never rounded up, and say so when
    /// an amount is under a cent rather than showing zero (#4464).
    #[test]
    fn tile_amounts_have_two_decimals_and_name_less_than_a_cent() {
        for (nano_eur, text) in [
            (0, "$0.00"),
            (1, "< $0.01"),
            (3_385_000, "< $0.01"),
            (9_999_999, "< $0.01"),
            (10_000_000, "$0.01"),
            (13_937_000, "$0.01"),
            (17_829_999_999, "$17.82"),
            (-3_385_000, "> -$0.01"),
            (-10_000_000, "-$0.01"),
            (-1_509_000_000, "-$1.50"),
        ] {
            assert_eq!(tile_euro_text(nano_eur), text, "{nano_eur}");
        }
    }

    /// Positive compute credit satisfies the onboarding payment step even
    /// without a saved card on file; zero or negative credit without a card
    /// keeps the step incomplete, and a saved card with zero credit completes
    /// it.
    #[test]
    fn positive_credit_balance_satisfies_onboarding_payment_step() {
        let one = [organization("example-org", true)];
        let at = |cli, billing, sandboxes| {
            build(
                cli,
                &one,
                &[reads(Some(billing), Some(sandboxes), Some(Vec::new()))],
                "example-org",
                NOW,
            )
            .get_started
        };

        // (a) No card + 0 credit -> payment step incomplete.
        let zero_credit = at(false, metered_with_balance(false, 0), NEVER).unwrap();
        assert_eq!(
            (
                zero_credit.done,
                zero_credit.card,
                zero_credit.credit_funded
            ),
            (0, false, false)
        );

        // No card + negative credit -> payment step incomplete.
        let negative_credit = at(false, metered_with_balance(false, -10_000_000), NEVER).unwrap();
        assert_eq!(
            (
                negative_credit.done,
                negative_credit.card,
                negative_credit.credit_funded
            ),
            (0, false, false)
        );

        // (b) No active plan + positive credit balance -> payment step stays incomplete (#7762).
        let positive_credit_no_plan =
            at(false, metered_with_balance(false, 25_000_000_000), NEVER).unwrap();
        assert_eq!(
            (
                positive_credit_no_plan.done,
                positive_credit_no_plan.card,
                positive_credit_no_plan.credit_funded,
                positive_credit_no_plan.unmetered,
            ),
            (0, false, false, false)
        );
        // Active plan + positive credit (no card) -> payment step complete via credit.
        let mut active_plan_credit = metered_with_balance(false, 25_000_000_000);
        active_plan_credit.has_active_plan = true;
        let positive_credit = at(false, active_plan_credit, NEVER).unwrap();
        assert_eq!(
            (
                positive_credit.done,
                positive_credit.card,
                positive_credit.credit_funded,
                positive_credit.unmetered,
            ),
            (1, true, true, false)
        );
        // With CLI and sandbox also done, an active plan hides the checklist (3 of 3).
        let mut active_plan_small = metered_with_balance(false, 1);
        active_plan_small.has_active_plan = true;
        assert_eq!(
            at(true, active_plan_small, RAN),
            None,
            "an active plan completes the billing step"
        );

        // (c) Saved card + 0 credit -> payment step complete via card.
        let saved_card_zero_credit = at(false, metered_with_balance(true, 0), NEVER).unwrap();
        assert_eq!(
            (
                saved_card_zero_credit.done,
                saved_card_zero_credit.card,
                saved_card_zero_credit.credit_funded,
            ),
            (1, true, false)
        );

        // Saved card + positive credit -> complete via card (not credit_funded).
        let saved_card_positive_credit =
            at(false, metered_with_balance(true, 25_000_000_000), NEVER).unwrap();
        assert_eq!(
            (
                saved_card_positive_credit.done,
                saved_card_positive_credit.card,
                saved_card_positive_credit.credit_funded,
            ),
            (1, true, false)
        );
    }

    /// An organization that pays for nothing has no card to add: the step is
    /// done, and its card shows ∞ instead of a balance.
    #[test]
    fn an_unmetered_organization_has_nothing_to_add() {
        let unmetered = BillingSummary {
            has_card: false,
            has_active_plan: true,
            plan_key: String::new(),
            card_added_credit_eligible: false,
            default_card: None,
            metered: false,
            balance_nano_eur: 0,
            month_nano_eur: 0,
        };
        let view = build(
            false,
            &[organization("unlimited", true)],
            &[reads(Some(unmetered), Some(NEVER), Some(Vec::new()))],
            "unlimited",
            NOW,
        );
        let steps = view.get_started.unwrap();
        assert!(steps.card && steps.unmetered && !steps.credit_funded);
        assert_eq!(steps.done, 1);
        assert_eq!(
            view.organizations[0].stats.as_ref().unwrap().balance,
            Balance::Unlimited
        );
    }

    /// The checklist follows the remembered organization, else the first; a
    /// member is told who can add the card.
    #[test]
    fn the_checklist_follows_the_current_organization_and_its_role() {
        let organizations = [organization("mine", true), organization("theirs", false)];
        let all = [
            reads(Some(metered(true)), Some(RAN), Some(Vec::new())),
            reads(Some(metered(false)), Some(NEVER), Some(Vec::new())),
        ];
        assert_eq!(
            build(true, &organizations, &all, "mine", NOW).get_started,
            None
        );
        assert_eq!(
            build(true, &organizations, &all, "", NOW).get_started,
            None,
            "no remembered organization: the first"
        );
        let theirs = build(true, &organizations, &all, "theirs", NOW)
            .get_started
            .unwrap();
        assert!(!theirs.can_admin);
        assert_eq!(theirs.billing_url, "/theirs/billing/");
        assert_eq!(theirs.new_sandbox_url, "/theirs/new/");
        let view = build(true, &organizations, &all, "theirs", NOW);
        assert_eq!(
            view.organizations[1].billing_url, None,
            "members get no Billing link"
        );
        assert_eq!(view.organizations[1].role, "Member");
    }

    /// A failing organization read keeps its card, without the figures it
    /// could not read; it never takes the others with it.
    #[test]
    fn a_failing_organization_keeps_its_card_without_stats() {
        let organizations = [organization("broken", true), organization("fine", true)];
        let view = build(
            true,
            &organizations,
            &[
                reads(None, None, None),
                reads(Some(metered(true)), Some(RAN), Some(vec![hour(0, 21)])),
            ],
            "fine",
            NOW,
        );
        let broken = &view.organizations[0];
        assert_eq!(broken.stats, None);
        assert!(broken.bars.is_empty() && !broken.no_usage);
        assert_eq!(broken.sandboxes_url, "/broken/");
        assert!(view.organizations[1].stats.is_some());
        // Billing without the Sandbox list is no stats either.
        let half = build(
            true,
            &organizations[..1],
            &[reads(Some(metered(true)), None, Some(Vec::new()))],
            "",
            NOW,
        );
        assert_eq!(half.organizations[0].stats, None);
    }

    /// The last 24 hours, oldest first and the current hour last, labelled in
    /// UTC; every card on one scale.
    #[test]
    fn the_charts_cover_the_last_day_on_one_scale() {
        let organizations = [organization("busy", true), organization("quiet", false)];
        let view = build(
            true,
            &organizations,
            &[
                reads(
                    Some(metered(true)),
                    Some(RAN),
                    // The current hour, the oldest shown, and one too old.
                    Some(vec![hour(0, 84), hour(23, 21), hour(24, 999)]),
                ),
                reads(Some(metered(true)), Some(RAN), Some(vec![hour(5, 42)])),
            ],
            "busy",
            NOW,
        );
        assert!(view.shared_scale);
        // The busiest hour, $0.84, sets one euro scale for every card: $1.00
        // at the top, 72 high.
        let ticks = &view.scale.as_ref().expect("a scale").ticks;
        assert_eq!(
            ticks
                .iter()
                .map(|tick| tick.label.as_str())
                .collect::<Vec<_>>(),
            ["$1.00", "$0.50", "$0"]
        );
        let busy = &view.organizations[0].bars;
        assert_eq!(busy.len(), 24);
        assert_eq!(
            busy[23],
            UsageBar {
                x: 280,
                y: 20,
                height: 60,
                label: "15:00 UTC, $0.84".into(),
            }
        );
        assert_eq!(
            busy[0],
            UsageBar {
                x: 4,
                y: 65,
                height: 15,
                label: "16:00 UTC, $0.21".into(),
            }
        );
        assert_eq!(busy[1].height, 0);
        assert_eq!(busy[1].label, "17:00 UTC, $0.00");
        let quiet = &view.organizations[1].bars;
        assert_eq!(quiet[18].height, 30, "$0.42 on the shared $1.00 scale");
        // One chart alone is on its own scale and says nothing of others.
        let alone = build(
            true,
            &organizations[..1],
            &[reads(
                Some(metered(true)),
                Some(RAN),
                Some(vec![hour(0, 1)]),
            )],
            "",
            NOW,
        );
        assert!(!alone.shared_scale);
        assert_eq!(alone.organizations[0].bars[23].height, 72);
        // Usage that could not be read draws no chart and claims nothing.
        let unread = build(
            true,
            &organizations[..1],
            &[reads(Some(metered(true)), Some(RAN), None)],
            "",
            NOW,
        );
        assert!(unread.organizations[0].bars.is_empty());
        assert!(!unread.organizations[0].no_usage);
    }

    #[test]
    fn payg_prompt_follows_card_and_bonus_eligibility_state() {
        let orgs = [organization("alpha", true)];
        let payg_no_card_eligible = BillingSummary {
            has_card: false,
            has_active_plan: true,
            plan_key: "payg".into(),
            card_added_credit_eligible: true,
            default_card: None,
            metered: true,
            balance_nano_eur: 5_000_000_000,
            month_nano_eur: 0,
        };
        let state1 = build_with_context(
            true,
            &orgs,
            &[reads(
                Some(payg_no_card_eligible.clone()),
                Some(RAN),
                Some(Vec::new()),
            )],
            "alpha",
            NOW,
            20_000_000_000,
            "csrf-1".into(),
        );
        assert_eq!(
            state1.organizations[0]
                .payg_prompt
                .as_ref()
                .map(|p| &p.kind),
            Some(&PaygPromptKind::AddCard {
                bonus: Some("$20".into()),
            })
        );
        assert_eq!(state1.organizations[0].plan_label, Some("Pay as you go"));

        // Second org without a card when user already claimed the bonus:
        // still shows the non-dismissible card prompt, without "$20".
        let payg_no_card_ineligible = BillingSummary {
            card_added_credit_eligible: false,
            ..payg_no_card_eligible
        };
        let state1_no_bonus = build_with_context(
            true,
            &orgs,
            &[reads(
                Some(payg_no_card_ineligible),
                Some(RAN),
                Some(Vec::new()),
            )],
            "alpha",
            NOW,
            20_000_000_000,
            "csrf-1".into(),
        );
        assert_eq!(
            state1_no_bonus.organizations[0]
                .payg_prompt
                .as_ref()
                .map(|p| &p.kind),
            Some(&PaygPromptKind::AddCard { bonus: None })
        );

        // State 2: PAYG + card on file -> upgrade prompt with saved card & credit.
        let payg_with_card = BillingSummary {
            has_card: true,
            has_active_plan: true,
            plan_key: "payg".into(),
            card_added_credit_eligible: false,
            default_card: Some("Visa •••• 4242".into()),
            metered: true,
            balance_nano_eur: 25_000_000_000,
            month_nano_eur: 0,
        };
        let state2 = build_with_context(
            true,
            &orgs,
            &[reads(Some(payg_with_card), Some(RAN), Some(Vec::new()))],
            "alpha",
            NOW,
            20_000_000_000,
            "csrf-2".into(),
        );
        assert_eq!(
            state2.organizations[0]
                .payg_prompt
                .as_ref()
                .map(|p| &p.kind),
            Some(&PaygPromptKind::Upgrade {
                default_card: Some("Visa •••• 4242".into()),
                credit_balance: "$25.00".into(),
            })
        );

        // State 3: Paid plan -> no PAYG prompt.
        let pro = BillingSummary {
            has_card: true,
            has_active_plan: true,
            plan_key: "pro".into(),
            card_added_credit_eligible: false,
            default_card: Some("Visa •••• 4242".into()),
            metered: true,
            balance_nano_eur: 0,
            month_nano_eur: 0,
        };
        let state3 = build_with_context(
            true,
            &orgs,
            &[reads(Some(pro), Some(RAN), Some(Vec::new()))],
            "alpha",
            NOW,
            20_000_000_000,
            "csrf-3".into(),
        );
        assert_eq!(state3.organizations[0].payg_prompt, None);
        assert_eq!(state3.organizations[0].plan_label, Some("Pro"));
    }
}
