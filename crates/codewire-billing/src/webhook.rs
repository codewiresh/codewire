//! Stripe webhook endpoint: `POST /api/webhooks/stripe`.
//!
//! Wire behavior (this third-party webhook uses its established
//! `{"error": "..."}` shape rather than the product error envelope):
//! - billing disabled → 404 `{"error":"billing is not enabled"}`
//! - no signing secret configured → 401
//!   `{"error":"webhook signing is not configured"}`
//! - bad signature → 400 `{"error":"invalid signature"}`
//! - verified, but an object the Stripe SDK cannot parse: recorded and 200
//!   for a type billing does not act on, else 400 as a bad signature
//! - duplicate while another worker holds an active processing lease → 503
//!   `{"error":"webhook event is currently being processed"}`
//! - handler failure → 500 `{"error":"webhook processing failed"}`
//! - success (or already completed duplicate) → 200 `{"status":"ok"}`
//!
//! The endpoint accepts a complete body up to 64KiB. Oversized payloads are
//! rejected before parsing; signatures are never calculated over a truncation.
//!
//! Event handling acquires a short-lived `'processing'` lease on
//! `stripe_webhook_events` (reclaimable after 60s if a worker crashes, OOMs,
//! or loses its database connection) and promotes the row to `'completed'`
//! only after the handler succeeds. Active in-flight duplicates receive 503 so
//! Stripe retries if the original worker fails; completed duplicates receive
//! 200 OK.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use codewire_server_core::org_deletion::{
    OrganizationBillingMutationError, run_organization_billing_mutation,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use stripe_webhook::{Event, EventObject, Webhook, WebhookError};
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::email::ReceiptData;
use crate::receipts::ReceiptSender;
use crate::routes::BillingState;

const MAX_BODY: usize = 65536;
const WEBHOOK_CLAIM_LEASE_SECS: i64 = 60;

fn err_response(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

pub async fn stripe_webhook(
    State(state): State<BillingState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !state.stripe.is_configured() {
        return err_response(StatusCode::NOT_FOUND, "billing is not enabled");
    }

    // HMAC accepts an empty key, so with no signing secret any caller could
    // sign its own event. Refuse every delivery until the secret is set.
    if state.stripe.webhook_secret().is_empty() {
        tracing::error!(
            "billing: Stripe webhook rejected because STRIPE_WEBHOOK_SECRET is not set"
        );
        return err_response(
            StatusCode::UNAUTHORIZED,
            "webhook signing is not configured",
        );
    }

    if body.len() > MAX_BODY {
        tracing::warn!(
            body_len = body.len(),
            "billing: oversized Stripe webhook rejected"
        );
        return err_response(StatusCode::PAYLOAD_TOO_LARGE, "webhook payload too large");
    }
    let payload = &body;
    let Ok(payload) = std::str::from_utf8(payload) else {
        return err_response(StatusCode::BAD_REQUEST, "invalid signature");
    };
    let signature = headers
        .get("Stripe-Signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let event = match Webhook::construct_event(payload, signature, state.stripe.webhook_secret()) {
        Ok(event) => event,
        // The SDK parses only after checking the signature and timestamp.
        Err(WebhookError::BadParse(reason)) => {
            if let Some(response) = record_unparsed_event(&state.pool, payload, &reason).await {
                return response;
            }
            tracing::warn!(error = %reason, "billing: webhook signature verification failed");
            return err_response(StatusCode::BAD_REQUEST, "invalid signature");
        }
        Err(e) => {
            if is_forged_probe(payload, &headers) {
                crate::stripe_delivery_check::record_forged_probe_refusal();
                tracing::info!("billing: refused the delivery check's forged event, as it must");
            } else {
                tracing::warn!(error = ?e, "billing: webhook signature verification failed");
            }
            return err_response(StatusCode::BAD_REQUEST, "invalid signature");
        }
    };

    match dispatch_webhook_event(&state, event).await {
        Ok(WebhookDeliveryOutcome::Processed | WebhookDeliveryOutcome::AlreadyCompleted) => {
            ok_response()
        }
        Ok(WebhookDeliveryOutcome::InFlight) => err_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook event is currently being processed",
        ),
        Err(e) => {
            tracing::error!(error = ?e, "billing: webhook processing failed");
            err_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "webhook processing failed",
            )
        }
    }
}

/// Whether an unverified body names the delivery check's forged event
/// ([`crate::stripe_delivery_check::FORGED_EVENT_ID`]) and carries the
/// single-use per-run nonce armed by the delivery check. Only a matching
/// probe consumes its nonce and is logged at INFO; a body carrying the probe
/// id without a valid nonce falls through to the WARN signature-failure path
/// (#4862, #5348).
fn is_forged_probe(payload: &str, headers: &HeaderMap) -> bool {
    #[derive(serde::Deserialize)]
    struct Envelope {
        id: String,
    }
    let is_probe_id = serde_json::from_str::<Envelope>(payload)
        .is_ok_and(|envelope| envelope.id == crate::stripe_delivery_check::FORGED_EVENT_ID);
    if !is_probe_id {
        return false;
    }
    headers
        .get(crate::stripe_delivery_check::FORGED_PROBE_NONCE_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(crate::stripe_delivery_check::consume_forged_probe_nonce)
}

fn ok_response() -> Response {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response()
}

/// A verified delivery whose object the Stripe SDK could not parse. When
/// billing does not act on its type, as with every customer's
/// `customer.updated` that the delivery check subscribes to, it is recorded by
/// id, type and time only and answered 200: refusing it would make Stripe
/// retry and in time disable the endpoint. `None` for a type billing acts on,
/// or a body without an id, type and time.
async fn record_unparsed_event(pool: &PgPool, payload: &str, reason: &str) -> Option<Response> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        id: String,
        #[serde(rename = "type")]
        event_type: String,
        created: i64,
    }
    let envelope = serde_json::from_str::<Envelope>(payload)
        .ok()
        .filter(|envelope| !HANDLED_EVENT_TYPES.contains(&envelope.event_type.as_str()))?;
    tracing::debug!(
        event_type = %envelope.event_type,
        error = %reason,
        "billing: recording an unhandled webhook event the Stripe SDK could not parse"
    );
    Some(
        match record_completed_event(pool, &envelope.id, &envelope.event_type, envelope.created)
            .await
        {
            Ok(()) => ok_response(),
            Err(error) => {
                tracing::error!(error = ?error, "billing: webhook processing failed");
                err_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "webhook processing failed",
                )
            }
        },
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WebhookClaimOutcome {
    Claimed { token: String },
    AlreadyCompleted,
    InFlight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebhookDeliveryOutcome {
    Processed,
    AlreadyCompleted,
    InFlight,
}

/// Records an unhandled delivery directly as `'completed'` so it is never
/// re-processed and can be observed by the delivery check.
async fn record_completed_event(
    pool: &PgPool,
    id: &str,
    event_type: &str,
    created: i64,
) -> sqlx::Result<()> {
    sqlx::query(
        r#"INSERT INTO stripe_webhook_events
               (id, event_type, stripe_created_at, processed_at, status, claim_token, claim_expires_at)
           VALUES ($1, $2, to_timestamp($3), NOW(), 'completed', NULL, NULL)
           ON CONFLICT (id) DO NOTHING"#,
    )
    .bind(id)
    .bind(event_type)
    .bind(created)
    .execute(pool)
    .await?;
    Ok(())
}

/// Acquires a `'processing'` lease on `stripe_webhook_events`, reclaiming an
/// expired `'processing'` lease left behind by a crashed worker.
async fn claim_event(
    pool: &PgPool,
    id: &str,
    event_type: &str,
    created: i64,
    lease_secs: i64,
) -> sqlx::Result<WebhookClaimOutcome> {
    let token = uuid::Uuid::new_v4().to_string();
    let claimed: Option<String> = sqlx::query_scalar(
        r#"INSERT INTO stripe_webhook_events
               (id, event_type, stripe_created_at, processed_at, status, claim_token, claim_expires_at)
           VALUES
               ($1, $2, to_timestamp($3), NOW(), 'processing', $4, NOW() + make_interval(secs => $5::double precision))
           ON CONFLICT (id) DO UPDATE SET
               event_type = EXCLUDED.event_type,
               stripe_created_at = COALESCE(EXCLUDED.stripe_created_at, stripe_webhook_events.stripe_created_at),
               processed_at = NOW(),
               status = 'processing',
               claim_token = EXCLUDED.claim_token,
               claim_expires_at = EXCLUDED.claim_expires_at
           WHERE stripe_webhook_events.status = 'processing'
             AND stripe_webhook_events.claim_expires_at <= NOW()
           RETURNING id"#,
    )
    .bind(id)
    .bind(event_type)
    .bind(created)
    .bind(&token)
    .bind(lease_secs)
    .fetch_optional(pool)
    .await?;
    if claimed.is_some() {
        return Ok(WebhookClaimOutcome::Claimed { token });
    }

    let existing_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM stripe_webhook_events WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    match existing_status.as_deref() {
        Some("completed") => Ok(WebhookClaimOutcome::AlreadyCompleted),
        _ => Ok(WebhookClaimOutcome::InFlight),
    }
}

/// Promotes a claimed `'processing'` row to `'completed'`, fenced by the
/// worker's lease token so a slow worker cannot clobber a reclaimed lease.
async fn complete_event(pool: &PgPool, id: &str, token: &str) -> anyhow::Result<()> {
    let completed: Option<String> = sqlx::query_scalar(
        r#"UPDATE stripe_webhook_events
           SET status = 'completed',
               claim_token = NULL,
               claim_expires_at = NULL,
               processed_at = NOW()
           WHERE id = $1
             AND status = 'processing'
             AND claim_token = $2
           RETURNING id"#,
    )
    .bind(id)
    .bind(token)
    .fetch_optional(pool)
    .await?;
    if completed.is_some() {
        return Ok(());
    }

    let existing_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM stripe_webhook_events WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    if existing_status.as_deref() == Some("completed") {
        return Ok(());
    }
    anyhow::bail!("billing: webhook lease for {id} was lost before completion")
}

/// Releases an owned `'processing'` lease on handler error so Stripe retries
/// immediately without waiting for the lease timeout.
async fn release_event(pool: &PgPool, id: &str, token: &str) {
    if let Err(err) = sqlx::query(
        r#"DELETE FROM stripe_webhook_events
           WHERE id = $1
             AND status = 'processing'
             AND claim_token = $2"#,
    )
    .bind(id)
    .bind(token)
    .execute(pool)
    .await
    {
        tracing::warn!(
            event_id = id,
            error = ?err,
            "billing: failed to release webhook processing lease; lease expiry will reclaim it"
        );
    }
}

/// The Stripe event types `handle_webhook_event` acts on. Billing's Stripe
/// endpoint check requires its endpoint to send each of them and nothing
/// else (#3263), so keep this list and the match in step.
pub const HANDLED_EVENT_TYPES: [&str; 8] = [
    "checkout.session.completed",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "invoice.created",
    "invoice.paid",
    "invoice.payment_failed",
    "invoice.finalized",
];

/// Mirrors `billing.HandleWebhookEvent`.
pub async fn handle_webhook_event(state: &BillingState, event: Event) -> anyhow::Result<()> {
    match dispatch_webhook_event(state, event).await? {
        WebhookDeliveryOutcome::Processed | WebhookDeliveryOutcome::AlreadyCompleted => Ok(()),
        WebhookDeliveryOutcome::InFlight => {
            anyhow::bail!("webhook event is currently being processed")
        }
    }
}

async fn dispatch_webhook_event(
    state: &BillingState,
    event: Event,
) -> anyhow::Result<WebhookDeliveryOutcome> {
    let pool = &state.pool;

    // Acquire a short-lived `'processing'` lease rather than marking the event
    // completed before running the handler, so a crash/OOM/failover mid-flight
    // lets Stripe's retry reclaim the lease instead of dropping the event.
    let token = match claim_event(
        pool,
        event.id.as_str(),
        &event.type_.to_string(),
        event.created,
        WEBHOOK_CLAIM_LEASE_SECS,
    )
    .await?
    {
        WebhookClaimOutcome::Claimed { token } => token,
        WebhookClaimOutcome::AlreadyCompleted => {
            tracing::debug!(event_id = %event.id, "billing: skipping completed duplicate webhook event");
            return Ok(WebhookDeliveryOutcome::AlreadyCompleted);
        }
        WebhookClaimOutcome::InFlight => {
            tracing::info!(
                event_id = %event.id,
                "billing: webhook event is already in flight on another worker; asking Stripe to retry"
            );
            return Ok(WebhookDeliveryOutcome::InFlight);
        }
    };

    let result: anyhow::Result<()> = async {
        match &event.data.object {
            EventObject::CheckoutSessionCompleted(session) => {
                handle_checkout_completed(state, session).await?
            }
            EventObject::CustomerSubscriptionCreated(sub)
            | EventObject::CustomerSubscriptionUpdated(sub)
            | EventObject::CustomerSubscriptionDeleted(sub) => {
                handle_subscription_event(state, sub, event.id.as_str(), event.created).await?
            }
            EventObject::InvoiceCreated(inv) => handle_invoice_created(state, inv).await?,
            EventObject::InvoicePaid(inv) => handle_invoice_paid(state, inv).await?,
            EventObject::InvoicePaymentFailed(inv) => {
                handle_invoice_payment_failed(state, inv).await?
            }
            EventObject::InvoiceFinalized(inv) => upsert_invoice(pool, inv).await?,
            _ => {
                tracing::debug!(event_type = %event.type_, "billing: unhandled webhook event type");
            }
        }
        Ok(())
    }
    .await;

    match result {
        Ok(()) => {
            complete_event(pool, event.id.as_str(), &token).await?;
            Ok(WebhookDeliveryOutcome::Processed)
        }
        Err(err) => {
            // A failed delivery must be retryable immediately; if release fails
            // (e.g. DB hiccup), the 60s lease expiry still makes it reclaimable.
            release_event(pool, event.id.as_str(), &token).await;
            Err(err)
        }
    }
}

fn expandable_id<T: stripe_types::Object>(e: &stripe_types::Expandable<T>) -> String
where
    T::Id: ToString,
{
    match e {
        stripe_types::Expandable::Id(id) => id.to_string(),
        stripe_types::Expandable::Object(o) => o.id().to_string(),
    }
}

// ── checkout.session.completed ──────────────────────────────────────

async fn handle_checkout_completed(
    state: &BillingState,
    session: &stripe_shared::CheckoutSession,
) -> anyhow::Result<()> {
    let pool = &state.pool;

    // Setup-mode session: persist the collected payment method.
    if session.mode == stripe_shared::CheckoutSessionMode::Setup {
        if let Some(si) = &session.setup_intent {
            let si = state
                .stripe
                .retrieve_setup_intent(&expandable_id(si))
                .await?;
            let org_id = session
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("org_id"))
                .cloned()
                .unwrap_or_default();
            if let (Some(pm), Some(customer)) = (si.payment_method, &session.customer)
                && !org_id.is_empty()
            {
                let customer_id = expandable_id(customer);
                let payment_method_id = expandable_id(&pm);
                let idempotency_key = provider_idempotency_key(
                    "default-payment-method",
                    &[&org_id, &customer_id, &payment_method_id],
                );
                match run_organization_billing_mutation(pool, &org_id, async {
                    state
                        .stripe
                        .set_default_payment_method(
                            &customer_id,
                            &payment_method_id,
                            &idempotency_key,
                        )
                        .await
                        .map_err(OrganizationBillingMutationError::ambiguous)
                })
                .await
                {
                    Ok(()) => {
                        crate::cards::sync_org_has_payment_method_best_effort(pool, &org_id, true)
                            .await;
                        tracing::info!(
                            customer_id,
                            "billing: payment method added via setup checkout"
                        );
                    }
                    Err(e) => {
                        tracing::error!(error = ?e, "billing: failed to set default payment method from setup")
                    }
                }
                settle_after_new_card(state, &org_id).await?;
            }
        }
        return Ok(());
    }

    if session.mode == stripe_shared::CheckoutSessionMode::Payment
        && session
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("kind"))
            .map(String::as_str)
            == Some(crate::stripe_client::CREDIT_TOP_UP_KIND)
    {
        return handle_credit_checkout(state, session).await;
    }

    if session.mode == stripe_shared::CheckoutSessionMode::Subscription
        && session
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("kind"))
            .map(String::as_str)
            == Some(crate::stripe_client::PLAN_SUBSCRIPTION_KIND)
    {
        return handle_plan_subscription_checkout(state, session).await;
    }

    tracing::warn!(session_id = %session.id, "billing: ignoring a completed checkout of unknown kind");
    Ok(())
}

async fn handle_plan_subscription_checkout(
    state: &BillingState,
    session: &stripe_shared::CheckoutSession,
) -> anyhow::Result<()> {
    let org_id = session
        .metadata
        .as_ref()
        .and_then(|m| m.get("org_id"))
        .map(String::as_str)
        .unwrap_or_default();
    if org_id.is_empty() {
        tracing::warn!(session_id = %session.id, "billing: plan checkout without org_id");
        return Ok(());
    }
    if session.status != Some(stripe_shared::CheckoutSessionStatus::Complete) {
        tracing::info!(
            session_id = %session.id,
            org_id,
            status = ?session.status,
            "billing: plan checkout session is not complete; skipping"
        );
        return Ok(());
    }
    let Some(customer_id) = session.customer.as_ref().map(expandable_id) else {
        tracing::error!(
            session_id = %session.id,
            org_id,
            "billing: plan checkout without a customer"
        );
        return Ok(());
    };
    if !crate::plan_subscriptions::org_owns_stripe_customer(&state.pool, org_id, &customer_id)
        .await?
    {
        tracing::error!(
            session_id = %session.id,
            org_id,
            "billing: plan checkout customer is not the organization's"
        );
        return Ok(());
    }
    let Some(sub_ref) = session.subscription.as_ref() else {
        tracing::warn!(session_id = %session.id, org_id, "billing: plan checkout without subscription");
        return Ok(());
    };
    let sub_id = expandable_id(sub_ref);
    let subscription = state.stripe.retrieve_subscription(&sub_id).await?;
    if expandable_id(&subscription.customer) != customer_id {
        tracing::error!(
            session_id = %session.id,
            org_id,
            subscription_id = %sub_id,
            "billing: plan checkout subscription customer mismatch"
        );
        return Ok(());
    }
    let Some(synced) = crate::plan_subscriptions::sync_subscription_state(
        &state.pool,
        org_id,
        &subscription,
        None,
        None,
    )
    .await?
    else {
        return Ok(());
    };
    if session.payment_status == stripe_shared::CheckoutSessionPaymentStatus::Paid
        && let Some(invoice_id) = subscription
            .latest_invoice
            .as_ref()
            .and_then(|inv| match inv {
                stripe_types::Expandable::Id(id) => id.as_ref().map(ToString::to_string),
                stripe_types::Expandable::Object(inv) => inv.id.as_ref().map(ToString::to_string),
            })
        && let Some((period_start, period_end)) =
            crate::plan_subscriptions::subscription_period(&subscription)
        && let Some(def) =
            crate::plan_subscriptions::lookup_plan_definition(&state.pool, &synced.plan).await?
        && def.included_compute_nano_usd > 0
    {
        crate::plan_subscriptions::grant_cycle_allowance(
            &state.pool,
            org_id,
            &def.plan_key,
            period_start,
            period_end,
            def.included_compute_nano_usd,
            &invoice_id,
        )
        .await?;
    }
    crate::plan_subscriptions::promote_subscription_default_payment_method(
        state,
        org_id,
        &customer_id,
        &subscription,
        false,
    )
    .await;
    Ok(())
}

async fn handle_subscription_event(
    state: &BillingState,
    sub: &stripe_shared::Subscription,
    event_id: &str,
    event_created: i64,
) -> anyhow::Result<()> {
    let pool = &state.pool;
    let org_id = resolve_subscription_org_id(pool, sub).await;
    if org_id.is_empty() {
        tracing::warn!(
            subscription_id = %sub.id,
            event_id,
            "billing: subscription event could not be matched to an organization"
        );
        return Ok(());
    }
    let created_at = OffsetDateTime::from_unix_timestamp(event_created).ok();
    let synced = crate::plan_subscriptions::sync_subscription_state(
        pool,
        &org_id,
        sub,
        Some(event_id),
        created_at,
    )
    .await?;
    if synced.as_ref().is_some_and(|s| s.applied)
        && matches!(
            sub.status,
            stripe_shared::SubscriptionStatus::Active
                | stripe_shared::SubscriptionStatus::Trialing
                | stripe_shared::SubscriptionStatus::PastDue
        )
    {
        let customer_id = expandable_id(&sub.customer);
        crate::plan_subscriptions::promote_subscription_default_payment_method(
            state,
            &org_id,
            &customer_id,
            sub,
            true,
        )
        .await;
    }
    Ok(())
}

async fn resolve_subscription_org_id(pool: &PgPool, sub: &stripe_shared::Subscription) -> String {
    let customer_id = expandable_id(&sub.customer);
    if customer_id.is_empty() {
        return String::new();
    }
    if let Some(org_id) = sub.metadata.get("org_id").filter(|id| !id.is_empty())
        && crate::plan_subscriptions::org_owns_stripe_customer(pool, org_id, &customer_id)
            .await
            .unwrap_or(false)
    {
        return org_id.clone();
    }
    if let Ok(Some(org)) = sqlx::query_scalar::<_, String>(
        r#"SELECT s.org_id
           FROM org_subscriptions s
           JOIN organizations o ON o.id = s.org_id
           WHERE s.stripe_subscription_id = $1 AND o.stripe_customer_id = $2"#,
    )
    .bind(sub.id.as_str())
    .bind(&customer_id)
    .fetch_optional(pool)
    .await
        && !org.is_empty()
    {
        return org;
    }
    if let Ok(Some(org)) = sqlx::query_scalar::<_, String>(
        "SELECT id FROM organizations WHERE stripe_customer_id = $1",
    )
    .bind(&customer_id)
    .fetch_optional(pool)
    .await
    {
        return org;
    }
    String::new()
}

/// A one-time credit purchase paid on Stripe's page (#3381): credits what was
/// paid, once, and makes the card it saved the organization's default, so
/// automatic top-up can charge it. Only a paid EUR session of the customer
/// the organization has is credited, for exactly the amount it was opened
/// for; anything else is logged and left alone. An error fails the delivery,
/// so Stripe retries it; crediting is idempotent.
async fn handle_credit_checkout(
    state: &BillingState,
    session: &stripe_shared::CheckoutSession,
) -> anyhow::Result<()> {
    let pool = &state.pool;
    let metadata = session.metadata.clone().unwrap_or_default();
    let field = |key: &str| metadata.get(key).map(String::as_str).unwrap_or_default();
    let (org_id, top_up_id) = (field("org_id"), field("top_up_id"));
    let session_id = session.id.as_str();
    if org_id.is_empty() || top_up_id.is_empty() {
        tracing::warn!(
            session_id,
            "billing: credit checkout without its organization"
        );
        return Ok(());
    }
    if session.payment_status != stripe_shared::CheckoutSessionPaymentStatus::Paid {
        tracing::info!(
            session_id,
            org_id,
            "billing: credit checkout completed unpaid"
        );
        return Ok(());
    }
    let amount_cents = session
        .amount_total
        .and_then(|amount| i32::try_from(amount).ok())
        .filter(|amount| crate::overview::AUTO_TOP_UP_CENTS.contains(amount));
    let Some(amount_cents) = amount_cents.filter(|amount| {
        field("amount_cents") == amount.to_string()
            && session.currency == Some(crate::stripe_client::BILLING_CURRENCY)
    }) else {
        tracing::error!(
            session_id,
            org_id,
            amount_total = ?session.amount_total,
            "billing: credit checkout amount does not match its purchase; not credited"
        );
        return Ok(());
    };
    let Some(customer_id) = session.customer.as_ref().map(expandable_id) else {
        tracing::error!(
            session_id,
            org_id,
            "billing: credit checkout without a customer"
        );
        return Ok(());
    };
    let owns: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1 AND stripe_customer_id = $2)",
    )
    .bind(org_id)
    .bind(&customer_id)
    .fetch_one(pool)
    .await?;
    if !owns {
        tracing::error!(
            session_id,
            org_id,
            "billing: credit checkout customer is not the organization's"
        );
        return Ok(());
    }
    let payment_intent = session.payment_intent.as_ref().map(expandable_id);
    let credited = crate::credit::credit_checkout_purchase(
        pool,
        org_id,
        top_up_id,
        amount_cents,
        payment_intent.as_deref().unwrap_or(session_id),
    )
    .await?;
    tracing::info!(org_id, top_up_id, credited, "billing: credit checkout paid");

    if let Some(payment_intent) = payment_intent
        && let Some(payment_method_id) = state
            .stripe
            .payment_intent_payment_method(&payment_intent)
            .await?
    {
        let idempotency_key = provider_idempotency_key(
            "default-payment-method",
            &[org_id, &customer_id, &payment_method_id],
        );
        match run_organization_billing_mutation(pool, org_id, async {
            state
                .stripe
                .set_default_payment_method(&customer_id, &payment_method_id, &idempotency_key)
                .await
                .map_err(OrganizationBillingMutationError::ambiguous)
        })
        .await
        {
            Ok(()) => {
                crate::cards::sync_org_has_payment_method_best_effort(pool, org_id, true).await;
            }
            Err(error) => {
                tracing::error!(
                    ?error,
                    org_id,
                    "billing: failed to save the credit checkout card"
                );
            }
        }
    }
    settle_after_new_card(state, org_id).await
}

/// A new card tops up a balance that ran out (#3381), where this deployment
/// enforces credit. Eligible first-time accounts receive the one-time sign-up
/// credit before this runs (#7411), so only an already-ineligible empty balance
/// triggers an immediate top-up. An error fails the delivery, so Stripe
/// retries; the top-up is idempotent.
async fn settle_after_new_card(state: &BillingState, org_id: &str) -> anyhow::Result<()> {
    if !state.credit_enforcement.is_on() {
        return Ok(());
    }
    let settlement = crate::credit::settle_organization(
        &state.pool,
        &state.stripe,
        state.credit_enforcement,
        org_id,
        true,
    )
    .await?;
    tracing::info!(
        org_id,
        ?settlement,
        "billing: credit settled after a new card"
    );
    Ok(())
}

// ── invoice.* ────────────────────────────────────────────────────────

async fn handle_invoice_created(
    state: &BillingState,
    inv: &stripe_shared::Invoice,
) -> anyhow::Result<()> {
    let pool = &state.pool;
    upsert_invoice(pool, inv).await?;
    Ok(())
}

fn provider_idempotency_key(kind: &str, parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    format!("cw-{kind}-{:x}", hasher.finalize())
}

/// The top-up an invoice charges, when it is an automatic credit top-up.
fn top_up_id(inv: &stripe_shared::Invoice) -> Option<&str> {
    let metadata = inv.metadata.as_ref()?;
    (metadata.get("kind").map(String::as_str) == Some("credit_top_up"))
        .then(|| metadata.get("top_up_id").map(String::as_str))
        .flatten()
        .filter(|id| !id.is_empty())
}

async fn handle_invoice_paid(
    state: &BillingState,
    inv: &stripe_shared::Invoice,
) -> anyhow::Result<()> {
    let pool = &state.pool;
    upsert_invoice(pool, inv).await?;
    if let (Some(top_up_id), Some(invoice_id)) = (top_up_id(inv), inv.id.as_deref()) {
        crate::credit::complete_top_up(pool, top_up_id, invoice_id).await?;
    }

    let invoice_id = inv.id.as_deref().unwrap_or_default();
    let org_id = resolve_invoice_org_id(pool, inv).await;

    // Grant the monthly compute allowance for paid USD cycle/initial
    // subscription invoices idempotently by stripe_invoice_id (#6659).
    // Rejects proration (subscription_update), manual, $0, non-USD, and
    // non-matching subscription or price invoices.
    let sub_id = invoice_subscription_id(inv);
    let is_cycle_invoice = matches!(
        inv.billing_reason,
        Some(
            stripe_shared::InvoiceBillingReason::SubscriptionCreate
                | stripe_shared::InvoiceBillingReason::SubscriptionCycle
        )
    );
    if !sub_id.is_empty()
        && !org_id.is_empty()
        && !invoice_id.is_empty()
        && is_cycle_invoice
        && inv.currency == crate::stripe_client::BILLING_CURRENCY
        && inv.amount_paid > 0
    {
        let sub_matches: bool = sqlx::query_scalar(
            r#"SELECT EXISTS (
                   SELECT 1 FROM org_subscriptions
                   WHERE org_id = $1 AND stripe_subscription_id = $2
               )"#,
        )
        .bind(&org_id)
        .bind(&sub_id)
        .fetch_one(pool)
        .await?;
        if sub_matches
            && let Some((def, line_period)) = resolve_invoice_plan(pool, inv).await?
            && def.included_compute_nano_usd > 0
        {
            let period = line_period.or_else(|| {
                let start = OffsetDateTime::from_unix_timestamp(inv.period_start).ok()?;
                let end = OffsetDateTime::from_unix_timestamp(inv.period_end).ok()?;
                (end > start).then_some((start, end))
            });
            if let Some((period_start, period_end)) = period {
                crate::plan_subscriptions::grant_cycle_allowance(
                    pool,
                    &org_id,
                    &def.plan_key,
                    period_start,
                    period_end,
                    def.included_compute_nano_usd,
                    invoice_id,
                )
                .await?;
            }
        }
    }

    if state.receipts == ReceiptSender::Stripe {
        // Stripe emails this receipt (#4816). receipt_sent_at stays NULL: it
        // records only receipts billing sent, so NULL does not mean one is
        // still owed.
        tracing::info!(
            invoice_id,
            "Stripe sends this invoice's receipt; billing sends none"
        );
    } else if state.email.is_configured() {
        let receipt_sent: bool = sqlx::query_scalar(
            r#"SELECT receipt_sent_at IS NOT NULL FROM stripe_invoices WHERE stripe_invoice_id = $1"#,
        )
        .bind(invoice_id)
        .fetch_optional(pool)
        .await?
        .unwrap_or(false);

        if !receipt_sent && let Some(org_email) = org_owner_email_by_customer(pool, inv).await {
            let mut data = ReceiptData {
                invoice_number: inv.number.clone().unwrap_or_default(),
                date: format_go_date(inv.created, "long"),
                amount_paid: inv.amount_paid,
                subtotal: invoice_subtotal(inv),
                net_amount_due: inv.amount_due,
                currency: inv.currency.to_string(),
                hosted_invoice_url: inv.hosted_invoice_url.clone().unwrap_or_default(),
                invoice_pdf: inv.invoice_pdf.clone().unwrap_or_default(),
                charge_reasons: invoice_line_descriptions(inv, false),
                credit_reasons: invoice_line_descriptions(inv, true),
                ..Default::default()
            };
            // A one-off invoice, such as a top-up, covers no period.
            if inv.period_start > 0 && inv.period_end > inv.period_start {
                data.period_start = format_go_date(inv.period_start, "short");
                data.period_end = format_go_date(inv.period_end, "short");
            }
            // A failed send fails the delivery, so Stripe retries it: paying
            // never ends without a receipt. Everything above is idempotent,
            // and the event below is logged once, after the receipt.
            state.email.send_payment_receipt(&org_email, &data).await?;
            let _ = sqlx::query(
                r#"UPDATE stripe_invoices SET receipt_sent_at = NOW() WHERE stripe_invoice_id = $1"#,
            )
            .bind(invoice_id)
            .execute(pool)
            .await;
        }
    }

    log_billing_event(
        pool,
        "invoice_paid",
        &org_id,
        Some(inv.amount_paid as i32),
        &inv.currency.to_string(),
        invoice_id,
        serde_json::json!({"invoice_number": inv.number.clone().unwrap_or_default()}),
    )
    .await;

    // Last, so a delivery that fails above, and is redelivered, notifies once.
    if inv.amount_paid > 0 && !org_id.is_empty() && !invoice_id.is_empty() {
        crate::google_ads::notify(
            pool,
            state.google_ads.as_ref(),
            crate::google_ads::PurchaseConversion {
                stripe_invoice_id: invoice_id.to_owned(),
                organization_id: org_id.clone(),
                amount_cents: inv.amount_paid,
                currency: inv.currency.to_string(),
                at: OffsetDateTime::now_utc(),
            },
        );
        crate::umami::notify(
            pool,
            state.umami.as_ref(),
            crate::umami::RevenueEvent {
                stripe_invoice_id: invoice_id.to_owned(),
                organization_id: org_id.clone(),
                amount_cents: inv.amount_paid,
                currency: inv.currency.to_string(),
                kind: crate::umami::invoice_revenue_kind(inv.metadata.as_ref(), !sub_id.is_empty()),
            },
        );
    }
    if let Some(kind) = crate::operator_notice::purchase_kind(inv.metadata.as_ref())
        && !org_id.is_empty()
    {
        crate::operator_notice::notify(
            pool,
            &state.email,
            &state.frontend_origin,
            state.operator_email.as_deref(),
            crate::operator_notice::CreditPurchase {
                organization_id: org_id,
                amount_cents: inv.amount_paid,
                currency: inv.currency.to_string(),
                kind,
                at: OffsetDateTime::now_utc(),
            },
        );
    }

    Ok(())
}

async fn handle_invoice_payment_failed(
    state: &BillingState,
    inv: &stripe_shared::Invoice,
) -> anyhow::Result<()> {
    let pool = &state.pool;
    upsert_invoice(pool, inv).await?;
    if let Some(top_up_id) = top_up_id(inv) {
        crate::credit::fail_top_up(pool, top_up_id, inv.id.as_deref(), "invoice_payment_failed")
            .await?;
    }

    let invoice_id = inv.id.as_deref().unwrap_or_default();
    let org_id = resolve_invoice_org_id(pool, inv).await;
    log_billing_event(
        pool,
        "invoice_failed",
        &org_id,
        Some(inv.amount_due as i32),
        &inv.currency.to_string(),
        invoice_id,
        serde_json::json!({"invoice_number": inv.number.clone().unwrap_or_default()}),
    )
    .await;

    if state.email.is_configured()
        && let Some(org_email) = org_owner_email_by_customer(pool, inv).await
    {
        let organization = organization_for_email(pool, &org_id, "payment failed").await;
        if let Err(e) = state
            .email
            .send_payment_failed(
                &org_email,
                organization.slug.as_deref(),
                organization.name.as_deref(),
                inv.amount_due,
                &inv.currency.to_string(),
            )
            .await
        {
            tracing::error!(error = ?e, "billing: failed to send payment failed email");
        }
    }

    Ok(())
}

// ── Shared helpers ───────────────────────────────────────────────────

fn invoice_subscription_id(inv: &stripe_shared::Invoice) -> String {
    inv.parent
        .as_ref()
        .and_then(|p| p.subscription_details.as_ref())
        .map(|d| expandable_id(&d.subscription))
        .unwrap_or_default()
}

async fn upsert_invoice(pool: &PgPool, inv: &stripe_shared::Invoice) -> anyhow::Result<()> {
    let invoice_id = inv.id.as_deref().unwrap_or_default();
    let sub_id = invoice_subscription_id(inv);
    let org_id = resolve_invoice_org_id(pool, inv).await;
    if org_id.is_empty() {
        tracing::warn!(
            invoice_id,
            sub_id,
            "billing: upsertInvoice could not find org_id"
        );
        return Ok(()); // Can't link invoice to org.
    }

    let to_naive = |ts: i64| {
        OffsetDateTime::from_unix_timestamp(ts)
            .ok()
            .map(|t| PrimitiveDateTime::new(t.date(), t.time()))
    };
    let period_start = (inv.period_start > 0)
        .then(|| to_naive(inv.period_start))
        .flatten();
    let period_end = (inv.period_end > 0)
        .then(|| to_naive(inv.period_end))
        .flatten();

    sqlx::query(
        r#"INSERT INTO stripe_invoices (org_id, stripe_invoice_id, stripe_subscription_id,
                  status, amount_due, amount_paid, currency, hosted_invoice_url, invoice_pdf,
                  period_start, period_end)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           ON CONFLICT (stripe_invoice_id) DO UPDATE SET
                  status = EXCLUDED.status, amount_due = EXCLUDED.amount_due,
                  amount_paid = EXCLUDED.amount_paid, hosted_invoice_url = EXCLUDED.hosted_invoice_url,
                  invoice_pdf = EXCLUDED.invoice_pdf,
                  updated_at = NOW()"#,
    )
    .bind(&org_id)
    .bind(invoice_id)
    .bind((!sub_id.is_empty()).then_some(sub_id.clone()))
    .bind(inv.status.as_ref().map(|s| s.to_string()).unwrap_or_default())
    .bind(inv.amount_due as i32)
    .bind(inv.amount_paid as i32)
    .bind(inv.currency.to_string())
    .bind(&inv.hosted_invoice_url)
    .bind(&inv.invoice_pdf)
    .bind(period_start)
    .bind(period_end)
    .execute(pool)
    .await?;

    Ok(())
}

async fn resolve_invoice_org_id(pool: &PgPool, inv: &stripe_shared::Invoice) -> String {
    let sub_id = invoice_subscription_id(inv);
    if !sub_id.is_empty() {
        if let Ok(Some(org)) = sqlx::query_scalar::<_, String>(
            r#"SELECT org_id FROM org_subscriptions WHERE stripe_subscription_id = $1"#,
        )
        .bind(&sub_id)
        .fetch_optional(pool)
        .await
            && !org.is_empty()
        {
            return org;
        }
        if let Ok(Some(org)) = sqlx::query_scalar::<_, String>(
            r#"SELECT org_id FROM environment_subscriptions WHERE stripe_subscription_id = $1"#,
        )
        .bind(&sub_id)
        .fetch_optional(pool)
        .await
            && !org.is_empty()
        {
            return org;
        }
    }
    if let Some(customer) = &inv.customer
        && let Ok(Some(org)) = sqlx::query_scalar::<_, String>(
            r#"SELECT id FROM organizations WHERE stripe_customer_id = $1"#,
        )
        .bind(expandable_id(customer))
        .fetch_optional(pool)
        .await
    {
        return org;
    }
    String::new()
}

async fn org_owner_email_by_customer(
    pool: &PgPool,
    inv: &stripe_shared::Invoice,
) -> Option<String> {
    let customer = inv.customer.as_ref()?;
    sqlx::query_scalar(
        r#"SELECT u.email FROM organizations o
           JOIN org_members m ON m.org_id = o.id AND m.role = 'owner'
           JOIN users u ON u.id = m.user_id
           WHERE o.stripe_customer_id = $1
           ORDER BY m.created_at ASC LIMIT 1"#,
    )
    .bind(expandable_id(customer))
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

pub(crate) async fn org_owner_email_by_id(pool: &PgPool, org_id: &str) -> Option<String> {
    sqlx::query_scalar(
        r#"SELECT u.email FROM org_members m
           JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1 AND m.role = 'owner'
           ORDER BY m.created_at ASC LIMIT 1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// Every enabled member of the organization with a non-empty email address,
/// deduplicated and sorted deterministically.
pub(crate) async fn org_member_emails_by_id(
    pool: &PgPool,
    org_id: &str,
) -> anyhow::Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        r#"SELECT DISTINCT u.email FROM org_members m
           JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1
             AND u.enabled = true
             AND btrim(u.email) <> ''
           ORDER BY u.email"#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?)
}

/// The organization a billing email is about: its slug, for the link to its
/// Billing page (#4553), and its name, for the subject and the text (#5298).
/// Without them the email still goes, linking to the dashboard and in general
/// words: a missed "payment failed" is worse than a missing link or name.
/// The warning names the organization and the notice, never an address.
#[derive(Debug, Default)]
pub(crate) struct EmailOrganization {
    pub(crate) slug: Option<String>,
    pub(crate) name: Option<String>,
}

pub(crate) async fn organization_for_email(
    pool: &PgPool,
    org_id: &str,
    notice: &str,
) -> EmailOrganization {
    let (slug, name): (String, String) =
        sqlx::query_as(r#"SELECT slug, name FROM organizations WHERE id = $1"#)
            .bind(org_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
    let slug = Some(slug).filter(|slug| !slug.is_empty());
    if slug.is_none() {
        tracing::warn!(
            org_id,
            notice,
            "billing: the organization's slug was not found; the email links to the dashboard"
        );
    }
    EmailOrganization {
        slug,
        name: Some(name).filter(|name| !name.is_empty()),
    }
}

/// Mirrors `LogBillingEvent` (fire-and-forget; resource columns were
/// dropped from billing_events).
async fn log_billing_event(
    pool: &PgPool,
    event_type: &str,
    org_id: &str,
    amount_cents: Option<i32>,
    currency: &str,
    stripe_item_id: &str,
    metadata: serde_json::Value,
) {
    let metadata = if metadata.is_null() {
        None
    } else {
        Some(metadata)
    };
    if let Err(e) = sqlx::query(
        r#"INSERT INTO billing_events (event_type, org_id, amount_cents, currency, stripe_item_id, metadata)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
    )
    .bind(event_type)
    .bind((!org_id.is_empty()).then_some(org_id))
    .bind(amount_cents)
    .bind(currency)
    .bind((!stripe_item_id.is_empty()).then_some(stripe_item_id))
    .bind(metadata)
    .execute(pool)
    .await
    {
        tracing::warn!(event_type, error = ?e, "billing: failed to log event");
    }
}

/// Resolves the billed billing plan definition (and its line-item period, if
/// valid) authoritatively from the invoice's subscription line items' Stripe
/// Price IDs. Returns `Ok(None)` when no line item matches a known plan price.
async fn resolve_invoice_plan(
    pool: &PgPool,
    inv: &stripe_shared::Invoice,
) -> anyhow::Result<
    Option<(
        crate::plan_subscriptions::PlanDefinition,
        Option<(OffsetDateTime, OffsetDateTime)>,
    )>,
> {
    for line in &inv.lines.data {
        let Some(price_id) = line
            .pricing
            .as_ref()
            .and_then(|p| p.price_details.as_ref())
            .map(|pd| expandable_id(&pd.price))
        else {
            continue;
        };
        if let Some(def) =
            crate::plan_subscriptions::lookup_plan_by_stripe_price(pool, &price_id).await?
        {
            let start = OffsetDateTime::from_unix_timestamp(line.period.start).ok();
            let end = OffsetDateTime::from_unix_timestamp(line.period.end).ok();
            let period = match (start, end) {
                (Some(s), Some(e)) if e > s => Some((s, e)),
                _ => None,
            };
            return Ok(Some((def, period)));
        }
    }
    Ok(None)
}

fn invoice_subtotal(inv: &stripe_shared::Invoice) -> i64 {
    inv.lines
        .data
        .iter()
        .filter(|l| l.amount > 0)
        .map(|l| l.amount)
        .sum()
}

fn invoice_line_descriptions(inv: &stripe_shared::Invoice, credits: bool) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in &inv.lines.data {
        if credits && line.amount >= 0 {
            continue;
        }
        if !credits && line.amount <= 0 {
            continue;
        }
        let description = line
            .description
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| fallback_line_description(line, credits));
        if description.is_empty() || !seen.insert(description.clone()) {
            continue;
        }
        out.push(description);
    }
    out
}

fn fallback_line_description(line: &stripe_shared::InvoiceLineItem, credits: bool) -> String {
    use stripe_shared::BillingBillResourceInvoicingLinesParentsInvoiceLineItemParentType as T;
    match line.parent.as_ref().map(|p| &p.type_) {
        Some(T::SubscriptionItemDetails) => "Subscription charges",
        Some(T::InvoiceItemDetails) => {
            if credits {
                "Credits applied"
            } else {
                "Usage charges"
            }
        }
        _ => {
            if credits {
                "Credits applied"
            } else {
                "Usage and subscription charges"
            }
        }
    }
    .to_string()
}

/// Go time formats: `January 2, 2006` ("long") and `Jan 2, 2006`
/// ("short") — note the non-zero-padded day.
fn format_go_date(ts: i64, style: &str) -> String {
    let Ok(t) = OffsetDateTime::from_unix_timestamp(ts) else {
        return String::new();
    };
    crate::time_util::format_go_date_utc(t, style == "long")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkout_sessions::FrontendOrigin;
    use crate::email::EmailClient;
    use crate::stripe_client::StripeHandle;
    use codewire_server_core::credit_enforcement::CreditEnforcement;

    // The event shape async-stripe's own tests construct; Codewire does not
    // handle this type, so an accepted delivery goes on to the idempotency
    // record.
    const EVENT: &str = r#"{"id":"evt_forged","object":"event","api_version":"2017-05-25","created":1492774577,"livemode":false,"pending_webhooks":1,"data":{"object":{"object":"bank_account","country":"us","currency":"usd","id":"ba_test","last4":"6789","status":"verified"}},"type":"account.external_account.created"}"#;

    fn state(stripe: StripeHandle) -> BillingState {
        BillingState {
            // Never connected: every case below answers before any query, or
            // expects the query to fail. Port 1 refuses every connection, and
            // the pool retries a refused one until its acquire timeout, 30 s
            // by default. A short one brings the same error sooner; it can
            // never let a query through (#5311).
            pool: sqlx::postgres::PgPoolOptions::new()
                .acquire_timeout(std::time::Duration::from_millis(100))
                .connect_lazy("postgres://codewire@127.0.0.1:1/codewire")
                .unwrap(),
            stripe,
            email: EmailClient::disabled(),
            credit_enforcement: Default::default(),
            receipts: Default::default(),
            frontend_origin: FrontendOrigin::parse("https://app.codewire.test").unwrap(),
            operator_email: None,
            card_setup_address_key: crate::cards::CardSetupAddressKey::for_test("unused"),
            google_ads: None,
            umami: None,
        }
    }

    async fn deliver(stripe: StripeHandle, signed_with: &str) -> (StatusCode, serde_json::Value) {
        let mut headers = HeaderMap::new();
        headers.insert(
            "Stripe-Signature",
            Webhook::generate_test_header(EVENT, signed_with, None)
                .parse()
                .unwrap(),
        );
        let response = stripe_webhook(
            State(state(stripe)),
            headers,
            axum::body::Bytes::from_static(EVENT.as_bytes()),
        )
        .await;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[test]
    fn stripe_accepts_a_signature_made_with_an_empty_key() {
        // Why the guard exists: the library does not refuse an empty secret.
        let header = Webhook::generate_test_header(EVENT, "", None);
        assert!(Webhook::construct_event(EVENT, &header, "").is_ok());
    }

    #[tokio::test]
    async fn webhooks_are_refused_while_the_signing_secret_is_empty() {
        // The attack: with no secret configured, sign with the empty key.
        let (status, body) = deliver(StripeHandle::for_test("http://127.0.0.1:1"), "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "webhook signing is not configured");
    }

    #[tokio::test]
    async fn a_configured_secret_rejects_an_empty_key_signature() {
        let stripe = StripeHandle::for_test("http://127.0.0.1:1").with_webhook_secret("whsec_test");
        let (status, body) = deliver(stripe, "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid signature");
    }

    /// Captures tracing events emitted during an async webhook call so tests
    /// can assert the exact level and message without a global subscriber.
    struct CapturedLogs(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

    struct MessageVisitor(String);

    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0 = value.to_owned();
            }
        }
    }

    impl tracing::Subscriber for CapturedLogs {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = MessageVisitor(String::new());
            event.record(&mut visitor);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), visitor.0));
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Serializes tests that assert exact deltas on the process-wide
    /// forged-probe refusal counter.
    static PROBE_COUNTER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn deliver_bad_signature(
        body: &str,
        probe_nonce: Option<&str>,
    ) -> (StatusCode, Vec<(tracing::Level, String)>) {
        use tracing::instrument::WithSubscriber as _;

        let mut headers = HeaderMap::new();
        headers.insert(
            "Stripe-Signature",
            Webhook::generate_test_header(body, "whsec_wrong", None)
                .parse()
                .unwrap(),
        );
        if let Some(nonce) = probe_nonce {
            headers.insert(
                crate::stripe_delivery_check::FORGED_PROBE_NONCE_HEADER,
                nonce.parse().unwrap(),
            );
        }
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let response = stripe_webhook(
            State(signed_state()),
            headers,
            axum::body::Bytes::from(body.to_owned()),
        )
        .with_subscriber(CapturedLogs(logs.clone()))
        .await;
        let captured = logs.lock().unwrap().clone();
        (response.status(), captured)
    }

    /// The delivery check's forged event is refused like any bad signature,
    /// counted in its own refusal counter, and logged at INFO only when it
    /// carries the single-use per-run nonce armed by the delivery check.
    /// Any other body — including one copying `FORGED_EVENT_ID` without the
    /// armed nonce or replaying a spent nonce — is logged at WARN as a real
    /// signature failure (#4862, #5348).
    #[tokio::test]
    async fn the_delivery_checks_forged_event_is_refused_and_told_apart() {
        use crate::stripe_delivery_check::{
            FORGED_EVENT_ID, arm_forged_probe_nonce, forged_event_body,
            forged_probe_refusals_count, post_forged_event,
        };

        let _guard = PROBE_COUNTER_TEST_LOCK.lock().await;
        let body = forged_event_body(OffsetDateTime::now_utc().unix_timestamp());

        // Arm a real per-run nonce so we also prove bogus attempts do not
        // consume or disturb it.
        let armed = arm_forged_probe_nonce();
        let before = forged_probe_refusals_count();

        // 1. Probe id without a nonce -> real signature failure (WARN), counter unchanged.
        let (status, logs) = deliver_bad_signature(&body, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(forged_probe_refusals_count(), before);
        assert!(logs.iter().any(|(lvl, msg)| {
            *lvl == tracing::Level::WARN && msg == "billing: webhook signature verification failed"
        }));
        assert!(!logs.iter().any(|(lvl, _)| *lvl == tracing::Level::INFO));

        // 2. Probe id with a wrong nonce -> real signature failure (WARN), counter unchanged.
        let (status, logs) = deliver_bad_signature(&body, Some("wrong-nonce")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(forged_probe_refusals_count(), before);
        assert!(logs.iter().any(|(lvl, msg)| {
            *lvl == tracing::Level::WARN && msg == "billing: webhook signature verification failed"
        }));

        // 3. Other ids or non-JSON carrying the armed nonce -> real failure (WARN),
        //    armed nonce left intact.
        for other in [
            unparsable("evt_other", "customer.updated"),
            unparsable(&format!("{FORGED_EVENT_ID}x"), "customer.updated"),
            "not json".to_owned(),
            r#"{"object":"event"}"#.to_owned(),
        ] {
            let (status, logs) = deliver_bad_signature(&other, Some(armed.nonce())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(forged_probe_refusals_count(), before);
            assert!(logs.iter().any(|(lvl, msg)| {
                *lvl == tracing::Level::WARN
                    && msg == "billing: webhook signature verification failed"
            }));
        }

        // 4. Legitimate probe carrying the armed nonce -> INFO, counter +1, nonce consumed.
        let (status, logs) = deliver_bad_signature(&body, Some(armed.nonce())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(forged_probe_refusals_count(), before + 1);
        assert!(logs.iter().any(|(lvl, msg)| {
            *lvl == tracing::Level::INFO
                && msg == "billing: refused the delivery check's forged event, as it must"
        }));
        assert!(!logs.iter().any(|(lvl, _)| *lvl == tracing::Level::WARN));

        // 5. Replaying the same body and nonce -> real signature failure (WARN), counter unchanged.
        let (status, logs) = deliver_bad_signature(&body, Some(armed.nonce())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(forged_probe_refusals_count(), before + 1);
        assert!(logs.iter().any(|(lvl, msg)| {
            *lvl == tracing::Level::WARN && msg == "billing: webhook signature verification failed"
        }));
        drop(armed);

        // 6. Full loopback round-trip: `post_forged_event` against the real router
        //    gets 400 and increments the probe refusal counter once.
        let app = crate::routes::router(signed_state());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let url = format!("http://{addr}/api/webhooks/stripe");
        let before_roundtrip = forged_probe_refusals_count();
        assert_eq!(post_forged_event(&url).await.unwrap(), 400);
        assert_eq!(forged_probe_refusals_count(), before_roundtrip + 1);
        server.abort();
    }

    /// A signed `event_type` event whose object the Stripe SDK cannot parse.
    fn unparsable(id: &str, event_type: &str) -> String {
        format!(
            r#"{{"id":"{id}","object":"event","api_version":"2026-04-22.dahlia","created":1780396200,"livemode":false,"pending_webhooks":1,"data":{{"object":{{"object":"customer","id":"cus_partial"}}}},"type":"{event_type}"}}"#
        )
    }

    async fn deliver_signed(billing: BillingState, payload: String) -> StatusCode {
        let mut headers = HeaderMap::new();
        headers.insert(
            "Stripe-Signature",
            Webhook::generate_test_header(&payload, "whsec_test", None)
                .parse()
                .unwrap(),
        );
        stripe_webhook(State(billing), headers, axum::body::Bytes::from(payload))
            .await
            .status()
    }

    fn signed_state() -> BillingState {
        state(StripeHandle::for_test("http://127.0.0.1:1").with_webhook_secret("whsec_test"))
    }

    #[tokio::test]
    async fn an_unparsable_event_of_a_handled_type_is_refused_before_the_database() {
        let payload = unparsable("evt_partial_invoice", "invoice.paid");
        let header = Webhook::generate_test_header(&payload, "whsec_test", None);
        assert!(matches!(
            Webhook::construct_event(&payload, &header, "whsec_test"),
            Err(WebhookError::BadParse(_))
        ));
        // The pool is never connected, so reaching it would answer 500.
        assert_eq!(
            deliver_signed(signed_state(), payload).await,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn an_unparsable_event_is_recorded_only_once_its_signature_and_timestamp_pass() {
        // The fallback relies on the SDK parsing last; pin that. Reaching the
        // never-connected pool would answer 500.
        let payload = unparsable("evt_partial_forged", "customer.updated");
        for header in [
            Webhook::generate_test_header(&payload, "whsec_other", None),
            Webhook::generate_test_header(
                &payload,
                "whsec_test",
                Some(OffsetDateTime::now_utc().unix_timestamp() - 301),
            ),
        ] {
            assert!(!matches!(
                Webhook::construct_event(&payload, &header, "whsec_test"),
                Err(WebhookError::BadParse(_))
            ));
            let mut headers = HeaderMap::new();
            headers.insert("Stripe-Signature", header.parse().unwrap());
            let response = stripe_webhook(
                State(signed_state()),
                headers,
                axum::body::Bytes::from(payload.clone()),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn db_any_customers_unparsable_customer_updated_is_recorded_and_answered_200() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL unset; skipping the unparsed webhook event flow");
            return;
        };
        let mut billing = signed_state();
        billing.pool = PgPool::connect(&url).await.unwrap();
        let id = format!("evt_unparsed_test_{}", uuid::Uuid::new_v4().simple());
        let payload = unparsable(&id, "customer.updated");
        let header = Webhook::generate_test_header(&payload, "whsec_test", None);
        assert!(matches!(
            Webhook::construct_event(&payload, &header, "whsec_test"),
            Err(WebhookError::BadParse(_))
        ));

        assert_eq!(
            deliver_signed(billing.clone(), payload.clone()).await,
            StatusCode::OK
        );
        let recorded: Option<String> =
            sqlx::query_scalar("SELECT event_type FROM stripe_webhook_events WHERE id = $1")
                .bind(&id)
                .fetch_optional(&billing.pool)
                .await
                .unwrap();
        assert_eq!(recorded.as_deref(), Some("customer.updated"));
        // A redelivery is a duplicate, and still 200.
        assert_eq!(
            deliver_signed(billing.clone(), payload).await,
            StatusCode::OK
        );

        sqlx::query("DELETE FROM stripe_webhook_events WHERE id = $1")
            .bind(&id)
            .execute(&billing.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn with_enforcement_off_a_new_card_charges_nothing() {
        // Neither the database nor Stripe is reachable, so doing anything
        // at all would fail.
        let mut billing = state(StripeHandle::for_test("http://127.0.0.1:1"));
        settle_after_new_card(&billing, "org_off").await.unwrap();
        billing.credit_enforcement = CreditEnforcement::On;
        settle_after_new_card(&billing, "org_on").await.unwrap_err();
    }

    #[test]
    fn go_date_formats_match() {
        // 2026-06-02 10:30 UTC.
        let ts = 1780396200;
        assert_eq!(format_go_date(ts, "long"), "June 2, 2026");
        assert_eq!(format_go_date(ts, "short"), "Jun 2, 2026");
    }

    #[tokio::test]
    async fn db_handle_invoice_paid_gates_allowance_on_reason_currency_amount_sub_and_price() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        let mut billing = signed_state();
        billing.pool = pool.clone();

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user_id = format!("wh-inv-user-{suffix}");
        let org_id = format!("wh-inv-org-{suffix}");
        let cus_id = format!("cus_wh_{suffix}");
        let sub_id = format!("sub_wh_{suffix}");
        let pro_price = format!("price_wh_pro_{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("{user_id}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, stripe_customer_id) \
             VALUES ($1, 'WH Org', $2, $3, $4)",
        )
        .bind(&org_id)
        .bind(format!("wh-inv-{suffix}"))
        .bind(&user_id)
        .bind(&cus_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO org_subscriptions (org_id, plan, status, stripe_subscription_id) \
             VALUES ($1, 'pro', 'active', $2)",
        )
        .bind(&org_id)
        .bind(&sub_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = $1 WHERE plan_key = 'pro'",
        )
        .bind(&pro_price)
        .execute(&pool)
        .await
        .unwrap();

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let start = now - 3600;
        let end = now + 86400 * 29;
        let make_inv = |inv_id: &str,
                        reason: &str,
                        currency: &str,
                        amount_paid: i64,
                        inv_sub: &str,
                        price_id: &str| {
            let v = serde_json::json!({
                "id": inv_id,
                "object": "invoice",
                "amount_due": amount_paid,
                "amount_overpaid": 0,
                "amount_paid": amount_paid,
                "amount_remaining": 0,
                "amount_shipping": 0,
                "attempt_count": 1,
                "attempted": true,
                "automatic_tax": { "enabled": false, "disabled_reason": null, "liability": null, "provider": null, "status": null },
                "automatically_finalizes_at": null,
                "billing_reason": reason,
                "collection_method": "charge_automatically",
                "created": now,
                "currency": currency,
                "customer": cus_id,
                "default_tax_rates": [],
                "discounts": [],
                "issuer": { "type": "self", "account": null },
                "lines": {
                    "object": "list",
                    "data": [{
                        "id": format!("il_{inv_id}"),
                        "object": "line_item",
                        "amount": amount_paid,
                        "currency": currency,
                        "discountable": false,
                        "discounts": [],
                        "livemode": false,
                        "metadata": {},
                        "period": { "start": start, "end": end },
                        "pricing": {
                            "type": "price_details",
                            "price_details": {
                                "price": price_id,
                                "product": "prod_pro"
                            }
                        },
                        "subtotal": amount_paid
                    }],
                    "has_more": false,
                    "url": "/v1/invoices/lines"
                },
                "livemode": false,
                "parent": {
                    "type": "subscription_details",
                    "quote_details": null,
                    "subscription_details": { "subscription": inv_sub, "metadata": {} }
                },
                "payment_settings": { "default_mandate": null, "payment_method_options": null, "payment_method_types": null },
                "period_end": end,
                "period_start": start,
                "post_payment_credit_notes_amount": 0,
                "pre_payment_credit_notes_amount": 0,
                "starting_balance": 0,
                "status": "paid",
                "status_transitions": { "finalized_at": null, "marked_uncollectible_at": null, "paid_at": now, "voided_at": null },
                "subtotal": amount_paid,
                "total": amount_paid,
                "total_discount_amounts": [],
                "total_taxes": []
            });
            miniserde::json::from_str::<stripe_shared::Invoice>(&v.to_string()).unwrap()
        };

        // Rejected cases: proration (subscription_update), $0, non-USD, mismatched sub, unknown price.
        for inv in [
            make_inv(
                &format!("in_upd_{suffix}"),
                "subscription_update",
                "usd",
                6000,
                &sub_id,
                &pro_price,
            ),
            make_inv(
                &format!("in_zero_{suffix}"),
                "subscription_cycle",
                "usd",
                0,
                &sub_id,
                &pro_price,
            ),
            make_inv(
                &format!("in_eur_{suffix}"),
                "subscription_cycle",
                "eur",
                4000,
                &sub_id,
                &pro_price,
            ),
            make_inv(
                &format!("in_other_sub_{suffix}"),
                "subscription_cycle",
                "usd",
                4000,
                "sub_other_unrelated",
                &pro_price,
            ),
            make_inv(
                &format!("in_unknown_price_{suffix}"),
                "subscription_cycle",
                "usd",
                4000,
                &sub_id,
                "price_unknown",
            ),
        ] {
            handle_invoice_paid(&billing, &inv).await.unwrap();
        }
        let rejected_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM billing_plan_allowances WHERE organization_id = $1",
        )
        .bind(&org_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            rejected_count, 0,
            "invalid/proration/$0/non-USD/mismatched invoices must not grant allowances"
        );

        // Accepted case: paid USD subscription_cycle matching org's subscription & Pro price.
        let good = make_inv(
            &format!("in_good_{suffix}"),
            "subscription_cycle",
            "usd",
            4000,
            &sub_id,
            &pro_price,
        );
        handle_invoice_paid(&billing, &good).await.unwrap();
        let granted: i64 = sqlx::query_scalar(
            "SELECT granted_nano_usd FROM billing_plan_allowances WHERE organization_id = $1",
        )
        .bind(&org_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(granted, 100_000_000_000);

        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = NULL WHERE plan_key = 'pro'",
        )
        .execute(&pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn db_handle_plan_subscription_checkout_sets_customer_default_payment_method() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user_id = format!("wh-plan-user-{suffix}");
        let org_id = format!("wh-plan-org-{suffix}");
        let cus_id = format!("cus_wh_plan_{suffix}");
        let sub_id = format!("sub_wh_plan_{suffix}");
        let sub_inv_id = format!("sub_wh_inv_{suffix}");
        let pro_price = format!("price_wh_plan_pro_{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("{user_id}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, stripe_customer_id) \
             VALUES ($1, 'WH Plan Org', $2, $3, $4)",
        )
        .bind(&org_id)
        .bind(format!("wh-plan-{suffix}"))
        .bind(&user_id)
        .bind(&cus_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = $1 WHERE plan_key = 'pro'",
        )
        .bind(&pro_price)
        .execute(&pool)
        .await
        .unwrap();

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let start = now - 3600;
        let end = now + 86400 * 29;
        let make_sub = |sid: &str, pm: Option<&str>, inv_id: &str| {
            let mut v = serde_json::json!({
                "id": sid,
                "object": "subscription",
                "automatic_tax": { "enabled": false },
                "billing_cycle_anchor": start,
                "billing_mode": { "type": "classic" },
                "cancel_at_period_end": false,
                "collection_method": "charge_automatically",
                "created": start,
                "currency": "usd",
                "customer": cus_id,
                "discounts": [],
                "invoice_settings": { "issuer": { "type": "self" } },
                "items": {
                    "object": "list",
                    "data": [{
                        "id": "si_wh_1",
                        "object": "subscription_item",
                        "created": start,
                        "current_period_start": start,
                        "current_period_end": end,
                        "discounts": [],
                        "metadata": {},
                        "plan": {
                            "id": pro_price, "object": "plan", "active": true,
                            "billing_scheme": "per_unit", "created": start, "currency": "usd",
                            "interval": "month", "interval_count": 1, "livemode": false,
                            "usage_type": "licensed"
                        },
                        "price": {
                            "id": pro_price, "object": "price", "active": true,
                            "billing_scheme": "per_unit", "created": start, "currency": "usd",
                            "livemode": false, "metadata": {}, "product": "prod_pro",
                            "type": "recurring"
                        },
                        "quantity": 1,
                        "subscription": sid
                    }],
                    "has_more": false,
                    "url": "/v1/subscription_items"
                },
                "latest_invoice": inv_id,
                "livemode": false,
                "metadata": { "org_id": org_id, "plan_key": "pro" },
                "start_date": start,
                "status": "active"
            });
            if let Some(pm) = pm {
                v["default_payment_method"] = serde_json::json!(pm);
            }
            v.to_string()
        };

        let updates =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
        let updates_post = updates.clone();
        let sub_direct_body = make_sub(
            &sub_id,
            Some("pm_checkout_direct"),
            &format!("in_d_{suffix}"),
        );
        let sub_inv_body = make_sub(&sub_inv_id, None, &format!("in_fb_{suffix}"));
        let cus_for_post = cus_id.clone();

        let app = axum::Router::new()
            .route(
                &format!("/v1/subscriptions/{sub_id}"),
                axum::routing::get(move || {
                    let body = sub_direct_body.clone();
                    async move { ([("content-type", "application/json")], body) }
                }),
            )
            .route(
                &format!("/v1/subscriptions/{sub_inv_id}"),
                axum::routing::get(move || {
                    let body = sub_inv_body.clone();
                    async move { ([("content-type", "application/json")], body) }
                }),
            )
            .route(
                &format!("/v1/invoices/in_fb_{suffix}"),
                axum::routing::get(|| async {
                    (
                        [("content-type", "application/json")],
                        r#"{"id":"in_fb","default_payment_method":null,"payments":{"data":[{"payment":{"payment_intent":"pi_wh_fb"}}]}}"#,
                    )
                }),
            )
            .route(
                "/v1/payment_intents/pi_wh_fb",
                axum::routing::get(|| async {
                    (
                        [("content-type", "application/json")],
                        r#"{"id":"pi_wh_fb","payment_method":"pm_checkout_via_pi"}"#,
                    )
                }),
            )
            .route(
                &format!("/v1/customers/{cus_id}"),
                axum::routing::post(move |headers: HeaderMap, body: String| {
                    let key = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let pm = url::form_urlencoded::parse(body.as_bytes())
                        .find(|(k, _)| k == "invoice_settings[default_payment_method]")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default();
                    updates_post.lock().unwrap().push((pm, key));
                    let resp = serde_json::json!({
                        "id": cus_for_post, "object": "customer", "created": now, "livemode": false
                    })
                    .to_string();
                    async move { ([("content-type", "application/json")], resp) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut billing = state(StripeHandle::for_test(&format!("http://{addr}")));
        billing.pool = pool.clone();

        let make_session = |cs_id: &str, sid: &str| {
            let v = serde_json::json!({
                "id": cs_id,
                "object": "checkout.session",
                "automatic_tax": {"enabled": false, "liability": null, "provider": null, "status": null},
                "created": now,
                "custom_fields": [],
                "custom_text": {"after_submit": null, "shipping_address": null, "submit": null, "terms_of_service_acceptance": null},
                "customer": cus_id,
                "expires_at": now + 3600,
                "livemode": false,
                "metadata": {"kind": crate::stripe_client::PLAN_SUBSCRIPTION_KIND, "org_id": org_id, "plan_key": "pro"},
                "mode": "subscription",
                "payment_method_types": ["card"],
                "payment_status": "paid",
                "shipping_options": [],
                "status": "complete",
                "subscription": sid
            });
            miniserde::json::from_str::<stripe_shared::CheckoutSession>(&v.to_string()).unwrap()
        };

        // 1. subscription.default_payment_method sets customer default payment method.
        let s1 = make_session(&format!("cs_wh_d_{suffix}"), &sub_id);
        handle_plan_subscription_checkout(&billing, &s1)
            .await
            .unwrap();
        // 2. When subscription.default_payment_method is absent, latest_invoice PI fallback sets it.
        let s2 = make_session(&format!("cs_wh_fb_{suffix}"), &sub_inv_id);
        handle_plan_subscription_checkout(&billing, &s2)
            .await
            .unwrap();

        let recorded = updates.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[0].0, "pm_checkout_direct");
        assert!(recorded[0].1.is_some());
        assert_eq!(recorded[1].0, "pm_checkout_via_pi");
        assert!(recorded[1].1.is_some());

        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = NULL WHERE plan_key = 'pro'",
        )
        .execute(&pool)
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn db_handle_subscription_event_backfills_default_pm_only_when_unset() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user_id = format!("wh-sub-user-{suffix}");
        let org_id = format!("wh-sub-org-{suffix}");
        let cus_id = format!("cus_wh_sub_{suffix}");
        let sub_id = format!("sub_wh_ev_{suffix}");
        let pro_price = format!("price_wh_sub_pro_{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("{user_id}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, stripe_customer_id) \
             VALUES ($1, 'WH Sub Org', $2, $3, $4)",
        )
        .bind(&org_id)
        .bind(format!("wh-sub-{suffix}"))
        .bind(&user_id)
        .bind(&cus_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = $1 WHERE plan_key = 'pro'",
        )
        .bind(&pro_price)
        .execute(&pool)
        .await
        .unwrap();

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let start = now - 3600;
        let end = now + 86400 * 29;
        let current_default = std::sync::Arc::new(std::sync::Mutex::new(Option::<String>::None));
        let updates = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        let get_default = current_default.clone();
        let post_default = current_default.clone();
        let post_updates = updates.clone();
        let cus_get = cus_id.clone();
        let cus_post = cus_id.clone();

        let app = axum::Router::new().route(
            &format!("/v1/customers/{cus_id}"),
            axum::routing::get(move || {
                let pm = get_default.lock().unwrap().clone();
                let body = serde_json::json!({
                    "id": cus_get, "object": "customer", "created": now, "livemode": false,
                    "invoice_settings": {"default_payment_method": pm}
                })
                .to_string();
                async move { ([("content-type", "application/json")], body) }
            })
            .post(move |body: String| {
                let pm = url::form_urlencoded::parse(body.as_bytes())
                    .find(|(k, _)| k == "invoice_settings[default_payment_method]")
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                post_updates.lock().unwrap().push(pm.clone());
                *post_default.lock().unwrap() = Some(pm);
                let resp = serde_json::json!({
                    "id": cus_post, "object": "customer", "created": now, "livemode": false
                })
                .to_string();
                async move { ([("content-type", "application/json")], resp) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut billing = state(StripeHandle::for_test(&format!("http://{addr}")));
        billing.pool = pool.clone();

        let make_sub = |status: &str, pm: &str| {
            let v = serde_json::json!({
                "id": sub_id,
                "object": "subscription",
                "automatic_tax": { "enabled": false },
                "billing_cycle_anchor": start,
                "billing_mode": { "type": "classic" },
                "cancel_at_period_end": false,
                "collection_method": "charge_automatically",
                "created": start,
                "currency": "usd",
                "customer": cus_id,
                "default_payment_method": pm,
                "discounts": [],
                "invoice_settings": { "issuer": { "type": "self" } },
                "items": {
                    "object": "list",
                    "data": [{
                        "id": "si_wh_ev_1",
                        "object": "subscription_item",
                        "created": start,
                        "current_period_start": start,
                        "current_period_end": end,
                        "discounts": [],
                        "metadata": {},
                        "plan": {
                            "id": pro_price, "object": "plan", "active": true,
                            "billing_scheme": "per_unit", "created": start, "currency": "usd",
                            "interval": "month", "interval_count": 1, "livemode": false,
                            "usage_type": "licensed"
                        },
                        "price": {
                            "id": pro_price, "object": "price", "active": true,
                            "billing_scheme": "per_unit", "created": start, "currency": "usd",
                            "livemode": false, "metadata": {}, "product": "prod_pro",
                            "type": "recurring"
                        },
                        "quantity": 1,
                        "subscription": sub_id
                    }],
                    "has_more": false,
                    "url": "/v1/subscription_items"
                },
                "livemode": false,
                "metadata": { "org_id": org_id, "plan_key": "pro" },
                "start_date": start,
                "status": status
            });
            miniserde::json::from_str::<stripe_shared::Subscription>(&v.to_string()).unwrap()
        };

        // 1. Customer default is null -> active subscription backfills it.
        let active_sub = make_sub("active", "pm_sub_1");
        handle_subscription_event(&billing, &active_sub, &format!("evt_1_{suffix}"), now)
            .await
            .unwrap();
        assert_eq!(*updates.lock().unwrap(), vec!["pm_sub_1"]);

        // 2. Customer already has a default -> later subscription update must NOT overwrite it.
        *current_default.lock().unwrap() = Some("pm_user_chosen".to_owned());
        let active_sub_other = make_sub("active", "pm_sub_other");
        handle_subscription_event(
            &billing,
            &active_sub_other,
            &format!("evt_2_{suffix}"),
            now + 10,
        )
        .await
        .unwrap();
        assert_eq!(*updates.lock().unwrap(), vec!["pm_sub_1"]);

        // 3. Canceled subscription must NOT set customer default even if unset.
        *current_default.lock().unwrap() = None;
        let canceled_sub = make_sub("canceled", "pm_canceled");
        handle_subscription_event(
            &billing,
            &canceled_sub,
            &format!("evt_3_{suffix}"),
            now + 20,
        )
        .await
        .unwrap();
        assert_eq!(*updates.lock().unwrap(), vec!["pm_sub_1"]);

        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = NULL WHERE plan_key = 'pro'",
        )
        .execute(&pool)
        .await
        .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn db_stripe_webhook_processing_lease_returns_503_in_flight_and_reclaims_after_crash() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = PgPool::connect(&url).await.unwrap();
        let suffix = &uuid::Uuid::new_v4().simple().to_string()[..10];
        let user_id = format!("usr_wh_lease_{suffix}");
        let org_id = format!("org_wh_lease_{suffix}");
        let cus_id = format!("cus_wh_lease_{suffix}");
        let sub_id = format!("sub_wh_lease_{suffix}");
        let pro_price = format!("price_wh_lease_pro_{suffix}");
        let event_id = format!("evt_wh_lease_{suffix}");
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let start = now - 3600;
        let end = now + 86400 * 29;

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("wh-lease-{suffix}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, stripe_customer_id) \
             VALUES ($1, 'WH Lease Org', $2, $3, $4)",
        )
        .bind(&org_id)
        .bind(format!("wh-lease-{suffix}"))
        .bind(&user_id)
        .bind(&cus_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = $1 WHERE plan_key = 'pro'",
        )
        .bind(&pro_price)
        .execute(&pool)
        .await
        .unwrap();

        let sub_obj = serde_json::json!({
            "id": sub_id,
            "object": "subscription",
            "automatic_tax": { "enabled": false },
            "billing_cycle_anchor": start,
            "billing_mode": { "type": "classic" },
            "cancel_at_period_end": false,
            "collection_method": "charge_automatically",
            "created": start,
            "currency": "usd",
            "customer": cus_id,
            "discounts": [],
            "invoice_settings": { "issuer": { "type": "self" } },
            "items": {
                "object": "list",
                "data": [{
                    "id": "si_wh_lease_1",
                    "object": "subscription_item",
                    "created": start,
                    "current_period_start": start,
                    "current_period_end": end,
                    "discounts": [],
                    "metadata": {},
                    "plan": {
                        "id": pro_price, "object": "plan", "active": true,
                        "billing_scheme": "per_unit", "created": start, "currency": "usd",
                        "interval": "month", "interval_count": 1, "livemode": false,
                        "usage_type": "licensed"
                    },
                    "price": {
                        "id": pro_price, "object": "price", "active": true,
                        "billing_scheme": "per_unit", "created": start, "currency": "usd",
                        "livemode": false, "metadata": {}, "product": "prod_pro",
                        "type": "recurring"
                    },
                    "quantity": 1,
                    "subscription": sub_id
                }],
                "has_more": false,
                "url": "/v1/subscription_items"
            },
            "livemode": false,
            "metadata": { "org_id": org_id, "plan_key": "pro" },
            "start_date": start,
            "status": "active"
        });
        let payload = serde_json::json!({
            "id": event_id,
            "object": "event",
            "api_version": "2025-03-31.basil",
            "created": now,
            "data": { "object": sub_obj },
            "livemode": false,
            "pending_webhooks": 1,
            "type": "customer.subscription.updated"
        })
        .to_string();

        let mut billing = signed_state();
        billing.pool = pool.clone();

        // 1. Worker A claims the event and crashes before completing (row stays 'processing').
        let crashed_token = match claim_event(
            &pool,
            &event_id,
            "customer.subscription.updated",
            now,
            WEBHOOK_CLAIM_LEASE_SECS,
        )
        .await
        .unwrap()
        {
            WebhookClaimOutcome::Claimed { token } => token,
            other => panic!("expected Claimed, got {other:?}"),
        };

        // 2. While Worker A's lease is active, a duplicate delivery MUST return 503 (never 200).
        let in_flight_status = deliver_signed(billing.clone(), payload.clone()).await;
        assert_eq!(in_flight_status, StatusCode::SERVICE_UNAVAILABLE);

        let sub_before_reclaim: Option<String> =
            sqlx::query_scalar("SELECT status FROM org_subscriptions WHERE org_id = $1")
                .bind(&org_id)
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert_eq!(sub_before_reclaim, None);

        // 3. Simulate Worker A's lease expiring after a pod crash/OOM/failover.
        sqlx::query(
            "UPDATE stripe_webhook_events \
             SET claim_expires_at = NOW() - interval '1 second' \
             WHERE id = $1",
        )
        .bind(&event_id)
        .execute(&pool)
        .await
        .unwrap();

        // 4. Stripe retry reclaims the expired lease, applies the subscription, and returns 200.
        let retry_status = deliver_signed(billing.clone(), payload.clone()).await;
        assert_eq!(retry_status, StatusCode::OK);

        let sub_after_reclaim: String =
            sqlx::query_scalar("SELECT status FROM org_subscriptions WHERE org_id = $1")
                .bind(&org_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(sub_after_reclaim, "active");

        let (row_status, row_token): (String, Option<String>) =
            sqlx::query_as("SELECT status, claim_token FROM stripe_webhook_events WHERE id = $1")
                .bind(&event_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(row_status, "completed");
        assert_eq!(row_token, None);

        // 5. Stale worker releasing its old token MUST NOT delete the completed row.
        release_event(&pool, &event_id, &crashed_token).await;
        let still_completed: String =
            sqlx::query_scalar("SELECT status FROM stripe_webhook_events WHERE id = $1")
                .bind(&event_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(still_completed, "completed");

        // 6. A duplicate delivery after completion returns 200 OK.
        let dup_after_complete = deliver_signed(billing, payload).await;
        assert_eq!(dup_after_complete, StatusCode::OK);

        sqlx::query("DELETE FROM stripe_webhook_events WHERE id = $1")
            .bind(&event_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE billing_plan_definitions SET stripe_price_id_test = NULL WHERE plan_key = 'pro'",
        )
        .execute(&pool)
        .await
        .unwrap();
    }
}
