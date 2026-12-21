//! Saved cards (#4750): the customer's cards and its default, the
//! SetupIntents the console's card form confirms, and removing a card.

use codewire_server_core::org_deletion::{
    OrganizationBillingMutationError, run_organization_billing_mutation,
};

use super::*;
use crate::checkout_sessions::billing_idempotency_key;

/// Internal payment-method resolution result, preserving the Stripe PaymentMethod
/// and Customer IDs so charge paths can backfill `invoice_settings.default_payment_method`
/// when a card came from a subscription or attached-cards fallback (#6824).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedPaymentMethod {
    pub(crate) customer_id: String,
    pub(crate) id: String,
    pub(crate) card: Option<CardSummary>,
    pub(crate) from_customer_default: bool,
}

enum CustomerDefaultLookup {
    /// Stripe is unconfigured, the customer was deleted, or Stripe answered 404.
    MissingCustomer,
    /// Customer has `invoice_settings.default_payment_method` set.
    Found(ResolvedPaymentMethod),
    /// Customer exists and is active, with `invoice_settings.default_payment_method` unset.
    Unset,
}

fn expandable_pm_parts(
    method: &stripe_types::Expandable<stripe_shared::PaymentMethod>,
    expand: bool,
) -> (String, Option<CardSummary>) {
    match method {
        stripe_types::Expandable::Object(method) => (
            method.id.to_string(),
            expand
                .then(|| method.card.as_ref().and_then(CardSummary::from_stripe))
                .flatten(),
        ),
        stripe_types::Expandable::Id(id) => (id.to_string(), None),
    }
}

/// A card saved to an organization's Stripe customer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedCard {
    /// Stripe's PaymentMethod ID.
    pub id: String,
    /// `None` when Stripe's values are out of range (see [`CardSummary`]).
    pub card: Option<CardSummary>,
}

impl StripeHandle {
    /// Mirrors `billing.OrgHasPaymentMethod`: false on any failure
    /// (no client, no customer, Stripe error, deleted customer) —
    /// the overview endpoint must not 500 because Stripe hiccuped.
    pub async fn org_has_payment_method(&self, pool: &PgPool, org_id: &str) -> bool {
        self.org_payment_method(pool, org_id, false).await.is_some()
    }

    /// Ensures the organization has a chargeable payment method before an
    /// off-session top-up charge: reads the customer's default (or active
    /// subscription / attached-card fallback) and backfills
    /// `customer.invoice_settings.default_payment_method` when only the
    /// fallback was set, so standalone `PayInvoice` calls succeed (#6824).
    pub(crate) async fn org_ensure_default_payment_method(
        &self,
        pool: &PgPool,
        org_id: &str,
    ) -> bool {
        let Ok(Some(resolved)) = self
            .try_org_payment_method_resolved(pool, org_id, false)
            .await
        else {
            return false;
        };
        if resolved.from_customer_default {
            return true;
        }
        let idempotency_key = billing_idempotency_key(
            "default-payment-method",
            &[org_id, &resolved.customer_id, &resolved.id],
        );
        match run_organization_billing_mutation(pool, org_id, async {
            self.set_default_payment_method(&resolved.customer_id, &resolved.id, &idempotency_key)
                .await
                .map_err(OrganizationBillingMutationError::ambiguous)
        })
        .await
        {
            Ok(()) => {
                tracing::info!(
                    org_id,
                    customer_id = %resolved.customer_id,
                    "billing: backfilled customer default payment method before top-up charge"
                );
                true
            }
            Err(error) => {
                tracing::error!(
                    ?error,
                    org_id,
                    customer_id = %resolved.customer_id,
                    "billing: failed to backfill customer default payment method before top-up charge"
                );
                false
            }
        }
    }

    /// The organization's payment method for overview display, expanding the
    /// card summary. Reads `customer.invoice_settings.default_payment_method`
    /// first, then falls back to the active subscription's default payment
    /// method and finally the customer's attached cards so overview never
    /// disagrees with `ListPaymentMethods` (#6824). `None` on any failure.
    pub async fn org_default_payment_method(
        &self,
        pool: &PgPool,
        org_id: &str,
    ) -> Option<DefaultPaymentMethod> {
        self.org_payment_method(pool, org_id, true).await
    }

    async fn org_payment_method(
        &self,
        pool: &PgPool,
        org_id: &str,
        expand: bool,
    ) -> Option<DefaultPaymentMethod> {
        self.try_org_payment_method(pool, org_id, expand)
            .await
            .ok()
            .flatten()
    }

    /// The organization's default card, for the admin credit question
    /// (#5094). `Ok(None)` only when there truly is none: Stripe not set up,
    /// no customer, no default or attached card, or one that isn't a card.
    /// `Err` when the database or Stripe couldn't answer, so a card that may
    /// be charged is never reported as absent.
    pub async fn org_default_card(
        &self,
        pool: &PgPool,
        org_id: &str,
    ) -> Result<Option<CardSummary>, PaymentMethodUnavailable> {
        Ok(self
            .try_org_payment_method(pool, org_id, true)
            .await?
            .and_then(|method| method.card))
    }

    async fn try_org_payment_method(
        &self,
        pool: &PgPool,
        org_id: &str,
        expand: bool,
    ) -> Result<Option<DefaultPaymentMethod>, PaymentMethodUnavailable> {
        Ok(self
            .try_org_payment_method_resolved(pool, org_id, expand)
            .await?
            .map(|resolved| DefaultPaymentMethod {
                card: resolved.card,
            }))
    }

    async fn try_org_payment_method_resolved(
        &self,
        pool: &PgPool,
        org_id: &str,
        expand: bool,
    ) -> Result<Option<ResolvedPaymentMethod>, PaymentMethodUnavailable> {
        if !self.is_configured() {
            return Ok(None);
        }
        let resolved = match Self::org_customer_id(pool, org_id).await? {
            None => None,
            Some(customer_id) => match self
                .try_customer_invoice_default(&customer_id, expand)
                .await?
            {
                CustomerDefaultLookup::MissingCustomer => None,
                CustomerDefaultLookup::Found(resolved) => Some(resolved),
                CustomerDefaultLookup::Unset => {
                    if let Some(sub_id) = Self::org_active_subscription_id(pool, org_id).await?
                        && let Some(resolved) = self
                            .try_subscription_default_payment_method(&customer_id, &sub_id, expand)
                            .await?
                    {
                        Some(resolved)
                    } else {
                        self.try_attached_card_payment_method(&customer_id, expand)
                            .await?
                    }
                }
            },
        };
        crate::cards::sync_org_has_payment_method_best_effort(pool, org_id, resolved.is_some())
            .await;
        Ok(resolved)
    }

    /// The organization's Stripe customer ID, if it has one.
    async fn org_customer_id(
        pool: &PgPool,
        org_id: &str,
    ) -> Result<Option<String>, PaymentMethodUnavailable> {
        let customer_id: Option<Option<String>> =
            sqlx::query_scalar(r#"SELECT stripe_customer_id FROM organizations WHERE id = $1"#)
                .bind(org_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| PaymentMethodUnavailable)?;
        Ok(customer_id.flatten().filter(|id| !id.is_empty()))
    }

    /// The organization's active Stripe subscription ID, if it has one.
    async fn org_active_subscription_id(
        pool: &PgPool,
        org_id: &str,
    ) -> Result<Option<String>, PaymentMethodUnavailable> {
        let subscription_id: Option<Option<String>> = sqlx::query_scalar(
            r#"SELECT stripe_subscription_id
               FROM org_subscriptions
               WHERE org_id = $1
                 AND status IN ('active', 'trialing', 'past_due')
                 AND stripe_subscription_id IS NOT NULL
                 AND stripe_subscription_id <> ''"#,
        )
        .bind(org_id)
        .fetch_optional(pool)
        .await
        .map_err(|_| PaymentMethodUnavailable)?;
        Ok(subscription_id.flatten().filter(|id| !id.is_empty()))
    }

    /// Reads ONLY `customer.invoice_settings.default_payment_method` without
    /// falling back to attached cards. Used by async subscription update
    /// webhooks to avoid overwriting an existing customer default card.
    pub(crate) async fn customer_invoice_default_payment_method(
        &self,
        customer_id: &str,
    ) -> Result<Option<String>, PaymentMethodUnavailable> {
        match self
            .try_customer_invoice_default(customer_id, false)
            .await?
        {
            CustomerDefaultLookup::Found(resolved) => Ok(Some(resolved.id)),
            CustomerDefaultLookup::MissingCustomer | CustomerDefaultLookup::Unset => Ok(None),
        }
    }

    /// The customer's `invoice_settings.default_payment_method` (falling back
    /// to an attached card when unset), expanded when `expand` is set.
    /// Nothing is logged: the expanded object carries the card's fingerprint,
    /// which only [`CardSummary::from_stripe`] reads past, keeping brand,
    /// last four digits and expiry.
    #[cfg(test)]
    pub(crate) async fn default_payment_method(
        &self,
        customer_id: &str,
        expand: bool,
    ) -> Option<DefaultPaymentMethod> {
        self.try_default_payment_method(customer_id, expand)
            .await
            .ok()
            .flatten()
    }

    /// As [`Self::default_payment_method`], telling a customer Stripe has no
    /// payment method for (or doesn't know, a 404) from a Stripe that couldn't
    /// answer.
    #[cfg(test)]
    pub(super) async fn try_default_payment_method(
        &self,
        customer_id: &str,
        expand: bool,
    ) -> Result<Option<DefaultPaymentMethod>, PaymentMethodUnavailable> {
        match self
            .try_customer_invoice_default(customer_id, expand)
            .await?
        {
            CustomerDefaultLookup::MissingCustomer => Ok(None),
            CustomerDefaultLookup::Found(resolved) => Ok(Some(DefaultPaymentMethod {
                card: resolved.card,
            })),
            CustomerDefaultLookup::Unset => Ok(self
                .try_attached_card_payment_method(customer_id, expand)
                .await?
                .map(|resolved| DefaultPaymentMethod {
                    card: resolved.card,
                })),
        }
    }

    async fn try_customer_invoice_default(
        &self,
        customer_id: &str,
        expand: bool,
    ) -> Result<CustomerDefaultLookup, PaymentMethodUnavailable> {
        let Some(client) = self.client.as_deref() else {
            return Ok(CustomerDefaultLookup::MissingCustomer);
        };
        let mut request = RetrieveCustomer::new(customer_id);
        if expand {
            request = request.expand(["invoice_settings.default_payment_method".to_string()]);
        }
        let customer = match request.send(client).await {
            Ok(stripe_core::customer::RetrieveCustomerReturned::Customer(customer)) => customer,
            Ok(_) => return Ok(CustomerDefaultLookup::MissingCustomer),
            Err(error) if stripe_not_found(&error) => {
                return Ok(CustomerDefaultLookup::MissingCustomer);
            }
            Err(_) => return Err(PaymentMethodUnavailable),
        };
        let Some(method) = customer
            .invoice_settings
            .and_then(|settings| settings.default_payment_method)
        else {
            return Ok(CustomerDefaultLookup::Unset);
        };
        let (id, card) = expandable_pm_parts(&method, expand);
        Ok(CustomerDefaultLookup::Found(ResolvedPaymentMethod {
            customer_id: customer_id.to_owned(),
            id,
            card,
            from_customer_default: true,
        }))
    }

    /// Fallback read of `subscription.default_payment_method` for organizations
    /// whose plan Checkout attached a card to the subscription without setting
    /// `customer.invoice_settings.default_payment_method` (#6824).
    pub(super) async fn try_subscription_default_payment_method(
        &self,
        customer_id: &str,
        subscription_id: &str,
        expand: bool,
    ) -> Result<Option<ResolvedPaymentMethod>, PaymentMethodUnavailable> {
        let Some(client) = self.client.as_deref() else {
            return Ok(None);
        };
        if subscription_id.is_empty() {
            return Ok(None);
        }
        let Ok(id) = subscription_id.parse::<stripe_shared::SubscriptionId>();
        let mut request = RetrieveSubscription::new(id);
        if expand {
            request = request.expand(["default_payment_method".to_string()]);
        }
        let subscription = match request.send(client).await {
            Ok(subscription) => subscription,
            Err(error) if stripe_not_found(&error) => return Ok(None),
            Err(_) => return Err(PaymentMethodUnavailable),
        };
        let Some(method) = subscription.default_payment_method else {
            return Ok(None);
        };
        let (pm_id, card) = expandable_pm_parts(&method, expand);
        if pm_id.is_empty() {
            return Ok(None);
        }
        Ok(Some(ResolvedPaymentMethod {
            customer_id: customer_id.to_owned(),
            id: pm_id,
            card,
            from_customer_default: false,
        }))
    }

    /// Fallback read of the customer's attached card payment methods so
    /// `GetBillingOverview` never reports `has_payment_method = false` while
    /// `ListPaymentMethods` displays a saved card (#6824).
    pub(super) async fn try_attached_card_payment_method(
        &self,
        customer_id: &str,
        expand: bool,
    ) -> Result<Option<ResolvedPaymentMethod>, PaymentMethodUnavailable> {
        let Some(client) = self.client.as_deref() else {
            return Ok(None);
        };
        if customer_id.is_empty() {
            return Ok(None);
        }
        let Ok(customer) = customer_id.parse::<stripe_shared::CustomerId>();
        let page = match ListPaymentMethodsCustomer::new(customer)
            .type_(ListPaymentMethodsCustomerType::Card)
            .limit(1)
            .send(client)
            .await
        {
            Ok(page) => page,
            Err(error) if stripe_not_found(&error) => return Ok(None),
            Err(_) => return Err(PaymentMethodUnavailable),
        };
        let Some(method) = page.data.first() else {
            return Ok(None);
        };
        Ok(Some(ResolvedPaymentMethod {
            customer_id: customer_id.to_owned(),
            id: method.id.to_string(),
            card: expand
                .then(|| method.card.as_ref().and_then(CardSummary::from_stripe))
                .flatten(),
            from_customer_default: false,
        }))
    }

    /// The customer's saved cards, newest first, and its default's ID. More
    /// than one page (100 cards) is an explicit failure.
    pub async fn list_cards(
        &self,
        customer_id: &str,
    ) -> Result<(Vec<SavedCard>, Option<String>), AppError> {
        let client = self.client()?;
        let customer = customer_id
            .parse::<stripe_shared::CustomerId>()
            .map_err(stripe_err)?;
        let page = ListPaymentMethodsCustomer::new(customer.clone())
            .type_(ListPaymentMethodsCustomerType::Card)
            .limit(100)
            .send(client)
            .await
            .map_err(stripe_err)?;
        if page.has_more {
            return Err(AppError::InternalMsg(
                "a customer has more than 100 saved cards".into(),
            ));
        }
        let cards = page
            .data
            .iter()
            .map(|method| SavedCard {
                id: method.id.to_string(),
                card: method.card.as_ref().and_then(CardSummary::from_stripe),
            })
            .collect();
        let default = match RetrieveCustomer::new(customer).send(client).await {
            Ok(stripe_core::customer::RetrieveCustomerReturned::Customer(customer)) => customer
                .invoice_settings
                .and_then(|settings| settings.default_payment_method)
                .map(|method| match method {
                    stripe_types::Expandable::Id(id) => id.to_string(),
                    stripe_types::Expandable::Object(method) => method.id.to_string(),
                }),
            Ok(_) => None,
            Err(error) => return Err(stripe_err(error)),
        };
        Ok((cards, default))
    }

    /// A SetupIntent that saves one card to the customer for charges made
    /// later, while nobody is present: its client secret confirms the
    /// console's card form, and the bank's check happens in that form.
    /// `metadata` is written with the secret key, so neither the browser nor
    /// a link can change it.
    pub async fn create_card_setup_intent(
        &self,
        customer_id: &str,
        metadata: std::collections::HashMap<String, String>,
    ) -> Result<stripe_shared::SetupIntent, AppError> {
        let client = self.client()?;
        CreateSetupIntent::new()
            .customer(customer_id)
            .payment_method_types(vec!["card".to_string()])
            .usage(CreateSetupIntentUsage::OffSession)
            .metadata(metadata)
            .send(client)
            .await
            .map_err(stripe_err)
    }

    /// Adds `key` = `value` to a SetupIntent's metadata, keeping the rest.
    pub async fn add_setup_intent_metadata(
        &self,
        id: &str,
        key: &str,
        value: &str,
    ) -> Result<(), AppError> {
        let client = self.client()?;
        let _: stripe_shared::SetupIntent = UpdateSetupIntent::new(
            id.parse::<stripe_shared::SetupIntentId>()
                .map_err(stripe_err)?,
        )
        .metadata([(key.to_owned(), value.to_owned())])
        .send(client)
        .await
        .map_err(stripe_err)?;
        Ok(())
    }

    /// Detaches a saved card from its customer.
    pub async fn detach_card(&self, payment_method_id: &str) -> Result<(), AppError> {
        let client = self.client()?;
        let _: stripe_shared::PaymentMethod = RequestBuilder::new(
            StripeMethod::Post,
            format!("/payment_methods/{payment_method_id}/detach"),
        )
        .customize()
        .send(client)
        .await
        .map_err(stripe_err)?;
        Ok(())
    }

    pub async fn retrieve_setup_intent(
        &self,
        id: &str,
    ) -> Result<stripe_shared::SetupIntent, AppError> {
        let client = self.client()?;
        RetrieveSetupIntent::new(
            id.parse::<stripe_shared::SetupIntentId>()
                .map_err(stripe_err)?,
        )
        .send(client)
        .await
        .map_err(stripe_err)
    }

    /// Retrieves `PaymentMethod.card.fingerprint` for card-bonus deduplication
    /// (#8386). Callers hash it with SHA-256 and never log or persist the raw
    /// Stripe fingerprint.
    pub async fn retrieve_payment_method_card_fingerprint(
        &self,
        payment_method_id: &str,
    ) -> Result<Option<String>, AppError> {
        let client = self.client()?;
        let method: stripe_shared::PaymentMethod = RequestBuilder::new(
            StripeMethod::Get,
            format!("/payment_methods/{payment_method_id}"),
        )
        .customize()
        .send(client)
        .await
        .map_err(stripe_err)?;
        Ok(method
            .card
            .and_then(|card| card.fingerprint)
            .map(|fp| fp.trim().to_owned())
            .filter(|fp| !fp.is_empty()))
    }

    /// Customer update setting invoice_settings.default_payment_method.
    pub async fn set_default_payment_method(
        &self,
        customer_id: &str,
        payment_method_id: &str,
        idempotency_key: &str,
    ) -> Result<(), AppError> {
        let client = self.client()?;
        let settings = UpdateCustomerInvoiceSettings {
            default_payment_method: Some(payment_method_id.to_string()),
            ..Default::default()
        };
        let idempotency_key = IdempotencyKey::new(idempotency_key).map_err(stripe_err)?;
        UpdateCustomer::new(
            customer_id
                .parse::<stripe_shared::CustomerId>()
                .map_err(stripe_err)?,
        )
        .invoice_settings(settings)
        .customize()
        .request_strategy(RequestStrategy::Idempotent(idempotency_key))
        .send(client)
        .await
        .map_err(stripe_err)?;
        Ok(())
    }
}
