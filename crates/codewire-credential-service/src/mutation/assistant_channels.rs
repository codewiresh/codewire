//! Gmail, Slack, and BYO iMessage/SMS (Linq/Blooio) credential mutations (#6875).

use std::sync::Arc;
use std::time::Duration;

use codewire_access::{CredentialAuthKind, CredentialId, CredentialMetadata, Owner, ProviderId};
use codewire_credential_broker::gmail::GmailAccessMode;
use codewire_credential_broker::messaging::{MessagingCredentialMaterial, is_valid_e164};
use codewire_credential_broker::provider_oauth::gmail::{GMAIL_SIGN_IN_LIFETIME, GmailSignInError};
use codewire_credential_broker::provider_oauth::notion::{
    NOTION_SIGN_IN_LIFETIME, NotionSignInError,
};
use codewire_credential_broker::provider_oauth::slack::{SLACK_SIGN_IN_LIFETIME, SlackSignInError};
use codewire_credential_broker::slack::SlackIdentityMode;
use codewire_platform_credentials::{CredentialRegistration, MAX_SEALED_TRANSIENT_TEXT_BYTES};
use codewire_protected_store::ProtectedValue;
use codewire_server_core::auth::CredentialMutationAuthority;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::claude::StartedSignIn;
use super::enrollment::Completed;
use super::*;

const SIGN_IN_START_TIMEOUT: Duration = Duration::from_secs(35);
const SIGN_IN_COMPLETE_TIMEOUT: Duration = Duration::from_secs(75);
const MAX_AUTHORIZATION_CODE_BYTES: usize = 4096;
const MAX_CLOCK_SKEW_SECONDS: u64 = 60;
const GMAIL_HANDLE_VERSION: &str = "cwgm1";
const GMAIL_HANDLE_PURPOSE: &str = "gmail-sign-in-handle";
const SLACK_HANDLE_VERSION: &str = "cwsl1";
const SLACK_HANDLE_PURPOSE: &str = "slack-sign-in-handle";
const NOTION_HANDLE_VERSION: &str = "cwnt1";
const NOTION_HANDLE_PURPOSE: &str = "notion-sign-in-handle";
const MAX_HANDLE_BYTES: usize = 5 + 22 + MAX_SEALED_TRANSIENT_TEXT_BYTES;
const MAX_MESSAGING_KEY_BYTES: usize = 2048;
const MAX_MESSAGING_RECIPIENTS: usize = 64;

impl CredentialMutationOwner {
    pub(super) async fn start_gmail_sign_in(
        &self,
        authority: CredentialMutationAuthority,
        access_mode: String,
        calendar_enabled: bool,
        drive_enabled: bool,
    ) -> Result<StartedSignIn, Error> {
        let access_mode = if access_mode.is_empty() {
            GmailAccessMode::ReadDraft
        } else {
            GmailAccessMode::parse(&access_mode).ok_or(Error::InvalidInput)?
        };
        let sign_in = self
            .shared
            .gmail_sign_in
            .as_ref()
            .ok_or(Error::GmailOAuthNotConfigured)?;
        let scope = Scope::new(authority, self.stop.child_token(), SIGN_IN_START_TIMEOUT)?;
        let _permit = {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            self.admit(*accepting)?
        };
        let started = sign_in
            .start(access_mode, calendar_enabled, drive_enabled)
            .map_err(gmail_sign_in_error)?;
        let issued_at = started
            .expires_at_unix()
            .checked_sub(GMAIL_SIGN_IN_LIFETIME.as_secs())
            .ok_or(Error::Unavailable)?;
        let binding = issued_at.to_string();
        let sealed = scope
            .wait(self.shared.store.seal_transient(
                &scope.owner,
                GMAIL_HANDLE_PURPOSE,
                &binding,
                started.handle().as_bytes(),
            ))
            .await?
            .map_err(store_error)?;
        Ok(StartedSignIn {
            authorize_url: started.authorize_url().to_owned(),
            handle: Zeroizing::new(format!(
                "{GMAIL_HANDLE_VERSION}.{binding}.{}",
                sealed.as_str()
            )),
            expires_at_unix: started.expires_at_unix(),
        })
    }

    pub(super) async fn complete_gmail_sign_in(
        &self,
        authority: CredentialMutationAuthority,
        name: String,
        handle: Zeroizing<String>,
        authorization_code: Zeroizing<Vec<u8>>,
        credential_id: Option<String>,
        expected_revision: Option<u64>,
    ) -> Result<CredentialMetadata, Error> {
        if self.shared.gmail_sign_in.is_none() {
            return Err(Error::GmailOAuthNotConfigured);
        }
        validate_name(&name)?;
        if handle.is_empty()
            || handle.len() > MAX_HANDLE_BYTES
            || authorization_code.is_empty()
            || authorization_code.len() > MAX_AUTHORIZATION_CODE_BYTES
        {
            return Err(Error::InvalidInput);
        }
        let pasted = Zeroizing::new(
            String::from_utf8(authorization_code.to_vec()).map_err(|_| Error::InvalidInput)?,
        );
        drop(authorization_code);
        let replacement = replacement_selector(credential_id, expected_revision)?;
        validate_target_name(&name, replacement.is_some())?;
        check_handle_issued_at(
            &handle,
            GMAIL_HANDLE_VERSION,
            GMAIL_SIGN_IN_LIFETIME.as_secs(),
            unix_now()?,
        )?;
        let scope = Scope::new(authority, self.stop.child_token(), SIGN_IN_COMPLETE_TIMEOUT)?;
        let deadline = scope.deadline;
        let cancelled = scope.cancel.clone();
        let _guard = cancelled.clone().drop_guard();
        let (sender, receiver) = oneshot::channel();
        {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            let permit = self.admit(*accepting)?;
            let shared = self.shared.clone();
            self.workers.spawn(async move {
                let _permit = permit;
                let result =
                    run_gmail_complete(shared, &scope, name, handle, pasted, replacement).await;
                let _ = sender.send(result);
            });
        }
        tokio::select! {
            biased;
            _ = cancelled.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Error::PublicationUnknown),
            result = receiver => result.map_err(|_| Error::PublicationUnknown)?,
        }
    }

    pub(super) async fn start_slack_sign_in(
        &self,
        authority: CredentialMutationAuthority,
        identity_mode: String,
    ) -> Result<StartedSignIn, Error> {
        let identity_mode = if identity_mode.is_empty() {
            SlackIdentityMode::Bot
        } else {
            SlackIdentityMode::parse(&identity_mode).ok_or(Error::InvalidInput)?
        };
        let sign_in = self
            .shared
            .slack_sign_in
            .as_ref()
            .ok_or(Error::SlackOAuthNotConfigured)?;
        let scope = Scope::new(authority, self.stop.child_token(), SIGN_IN_START_TIMEOUT)?;
        let _permit = {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            self.admit(*accepting)?
        };
        let started = sign_in.start(identity_mode).map_err(slack_sign_in_error)?;
        let issued_at = started
            .expires_at_unix()
            .checked_sub(SLACK_SIGN_IN_LIFETIME.as_secs())
            .ok_or(Error::Unavailable)?;
        let binding = issued_at.to_string();
        let sealed = scope
            .wait(self.shared.store.seal_transient(
                &scope.owner,
                SLACK_HANDLE_PURPOSE,
                &binding,
                started.handle().as_bytes(),
            ))
            .await?
            .map_err(store_error)?;
        Ok(StartedSignIn {
            authorize_url: started.authorize_url().to_owned(),
            handle: Zeroizing::new(format!(
                "{SLACK_HANDLE_VERSION}.{binding}.{}",
                sealed.as_str()
            )),
            expires_at_unix: started.expires_at_unix(),
        })
    }

    pub(super) async fn complete_slack_sign_in(
        &self,
        authority: CredentialMutationAuthority,
        name: String,
        handle: Zeroizing<String>,
        authorization_code: Zeroizing<Vec<u8>>,
        credential_id: Option<String>,
        expected_revision: Option<u64>,
    ) -> Result<CredentialMetadata, Error> {
        if self.shared.slack_sign_in.is_none() {
            return Err(Error::SlackOAuthNotConfigured);
        }
        validate_name(&name)?;
        if handle.is_empty()
            || handle.len() > MAX_HANDLE_BYTES
            || authorization_code.is_empty()
            || authorization_code.len() > MAX_AUTHORIZATION_CODE_BYTES
        {
            return Err(Error::InvalidInput);
        }
        let pasted = Zeroizing::new(
            String::from_utf8(authorization_code.to_vec()).map_err(|_| Error::InvalidInput)?,
        );
        drop(authorization_code);
        let replacement = replacement_selector(credential_id, expected_revision)?;
        validate_target_name(&name, replacement.is_some())?;
        check_handle_issued_at(
            &handle,
            SLACK_HANDLE_VERSION,
            SLACK_SIGN_IN_LIFETIME.as_secs(),
            unix_now()?,
        )?;
        let scope = Scope::new(authority, self.stop.child_token(), SIGN_IN_COMPLETE_TIMEOUT)?;
        let deadline = scope.deadline;
        let cancelled = scope.cancel.clone();
        let _guard = cancelled.clone().drop_guard();
        let (sender, receiver) = oneshot::channel();
        {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            let permit = self.admit(*accepting)?;
            let shared = self.shared.clone();
            self.workers.spawn(async move {
                let _permit = permit;
                let result =
                    run_slack_complete(shared, &scope, name, handle, pasted, replacement).await;
                let _ = sender.send(result);
            });
        }
        tokio::select! {
            biased;
            _ = cancelled.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Error::PublicationUnknown),
            result = receiver => result.map_err(|_| Error::PublicationUnknown)?,
        }
    }

    pub(super) async fn start_notion_sign_in(
        &self,
        authority: CredentialMutationAuthority,
    ) -> Result<StartedSignIn, Error> {
        let sign_in = self
            .shared
            .notion_sign_in
            .as_ref()
            .ok_or(Error::NotionOAuthNotConfigured)?;
        let scope = Scope::new(authority, self.stop.child_token(), SIGN_IN_START_TIMEOUT)?;
        let _permit = {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            self.admit(*accepting)?
        };
        let started = sign_in.start().map_err(notion_sign_in_error)?;
        let issued_at = started
            .expires_at_unix()
            .checked_sub(NOTION_SIGN_IN_LIFETIME.as_secs())
            .ok_or(Error::Unavailable)?;
        let binding = issued_at.to_string();
        let sealed = scope
            .wait(self.shared.store.seal_transient(
                &scope.owner,
                NOTION_HANDLE_PURPOSE,
                &binding,
                started.handle().as_bytes(),
            ))
            .await?
            .map_err(store_error)?;
        Ok(StartedSignIn {
            authorize_url: started.authorize_url().to_owned(),
            handle: Zeroizing::new(format!(
                "{NOTION_HANDLE_VERSION}.{binding}.{}",
                sealed.as_str()
            )),
            expires_at_unix: started.expires_at_unix(),
        })
    }

    pub(super) async fn complete_notion_sign_in(
        &self,
        authority: CredentialMutationAuthority,
        name: String,
        handle: Zeroizing<String>,
        authorization_code: Zeroizing<Vec<u8>>,
        credential_id: Option<String>,
        expected_revision: Option<u64>,
    ) -> Result<CredentialMetadata, Error> {
        if self.shared.notion_sign_in.is_none() {
            return Err(Error::NotionOAuthNotConfigured);
        }
        validate_name(&name)?;
        if handle.is_empty()
            || handle.len() > MAX_HANDLE_BYTES
            || authorization_code.is_empty()
            || authorization_code.len() > MAX_AUTHORIZATION_CODE_BYTES
        {
            return Err(Error::InvalidInput);
        }
        let pasted = Zeroizing::new(
            String::from_utf8(authorization_code.to_vec()).map_err(|_| Error::InvalidInput)?,
        );
        drop(authorization_code);
        let replacement = replacement_selector(credential_id, expected_revision)?;
        validate_target_name(&name, replacement.is_some())?;
        check_handle_issued_at(
            &handle,
            NOTION_HANDLE_VERSION,
            NOTION_SIGN_IN_LIFETIME.as_secs(),
            unix_now()?,
        )?;
        let scope = Scope::new(authority, self.stop.child_token(), SIGN_IN_COMPLETE_TIMEOUT)?;
        let deadline = scope.deadline;
        let cancelled = scope.cancel.clone();
        let _guard = cancelled.clone().drop_guard();
        let (sender, receiver) = oneshot::channel();
        {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            let permit = self.admit(*accepting)?;
            let shared = self.shared.clone();
            self.workers.spawn(async move {
                let _permit = permit;
                let result =
                    run_notion_complete(shared, &scope, name, handle, pasted, replacement).await;
                let _ = sender.send(result);
            });
        }
        tokio::select! {
            biased;
            _ = cancelled.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Error::PublicationUnknown),
            result = receiver => result.map_err(|_| Error::PublicationUnknown)?,
        }
    }

    pub(super) async fn add_messaging_credential(
        &self,
        authority: CredentialMutationAuthority,
        provider: String,
        name: String,
        api_key: Zeroizing<Vec<u8>>,
        allowed_recipients: Vec<String>,
        expires_at_unix: Option<u64>,
    ) -> Result<CredentialMetadata, Error> {
        if !matches!(provider.as_str(), "linq" | "blooio" | "sendblue") {
            return Err(Error::InvalidInput);
        }
        validate_name(&name)?;
        validate_new_name(&name)?;
        if let Some(expiry) = expires_at_unix
            && expiry <= unix_now()?
        {
            return Err(Error::InvalidInput);
        }
        if allowed_recipients.len() > MAX_MESSAGING_RECIPIENTS {
            return Err(Error::InvalidInput);
        }
        let mut normalized = Vec::with_capacity(allowed_recipients.len());
        for recipient in allowed_recipients {
            let trimmed = recipient.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !is_valid_e164(trimmed) {
                return Err(Error::InvalidInput);
            }
            if !normalized.iter().any(|existing| existing == trimmed) {
                normalized.push(trimmed.to_owned());
            }
        }
        let (key_str, api_secret, from_number, account_hint) =
            if provider == "sendblue" && api_key.is_empty() {
                // 1-click platform-managed Sendblue: requires server-side proof
                // that the caller verified ownership of this exact E.164 phone
                // number in an active organization with Assistant channels
                // enabled (via `verified_messaging_phones`).
                if normalized.len() != 1 {
                    return Err(Error::InvalidInput);
                }
                let user_id = authority.user_id();
                let target_phone = normalized.first().ok_or(Error::InvalidInput)?;
                if user_id.is_empty() || user_id.contains('|') {
                    return Err(Error::Denied);
                }
                let verified: bool = sqlx::query_scalar(
                    "SELECT public.codewire_platform_lock_owner('user:sendblue_verified', $1)",
                )
                .bind(format!("{user_id}|{target_phone}"))
                .fetch_one(&self.shared.pool)
                .await
                .map_err(|error| {
                    tracing::warn!(
                        %error,
                        "Sendblue verified phone ownership lookup failed"
                    );
                    Error::Unavailable
                })?;
                if !verified {
                    return Err(Error::Denied);
                }
                let platform_key = std::env::var("CODEWIRE_SENDBLUE_API_KEY_ID")
                    .ok()
                    .filter(|v| !v.is_empty())
                    .ok_or(Error::Unavailable)?;
                let platform_secret = std::env::var("CODEWIRE_SENDBLUE_API_SECRET_KEY")
                    .ok()
                    .filter(|v| !v.is_empty())
                    .ok_or(Error::Unavailable)?;
                let platform_from = std::env::var("CODEWIRE_SENDBLUE_FROM_NUMBER")
                    .ok()
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty() && is_valid_e164(v));
                let hint = Some(target_phone.clone());
                (platform_key, Some(platform_secret), platform_from, hint)
            } else {
                if api_key.is_empty()
                    || api_key.len() > MAX_MESSAGING_KEY_BYTES
                    || !api_key.iter().all(|b| b.is_ascii_graphic())
                {
                    return Err(Error::InvalidInput);
                }
                let raw = String::from_utf8(api_key.to_vec()).map_err(|_| Error::InvalidInput)?;
                if provider == "sendblue" {
                    let Some((id, secret)) = raw.split_once(':') else {
                        return Err(Error::InvalidInput);
                    };
                    if id.is_empty() || secret.is_empty() {
                        return Err(Error::InvalidInput);
                    }
                    (id.to_owned(), Some(secret.to_owned()), None, None)
                } else {
                    (raw, None, None, None)
                }
            };
        drop(api_key);
        let payload = MessagingCredentialMaterial {
            api_key: key_str,
            api_secret,
            from_number,
            allowed_recipients: normalized,
        };
        let encoded =
            Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| Error::InvalidInput)?);
        drop(payload);
        let material = ProtectedValue::new(encoded.to_vec()).map_err(|_| Error::InvalidInput)?;
        drop(encoded);

        let registration = CredentialRegistration {
            provider: ProviderId::parse(provider).map_err(|_| Error::InvalidInput)?,
            authentication_kind: CredentialAuthKind::ApiKey,
            display_name: name,
            account_hint,
            expires_at_unix,
        };
        let scope = Scope::new(
            authority,
            self.stop.child_token(),
            self.shared.mutation_timeout,
        )?;
        let deadline = scope.deadline;
        let cancelled = scope.cancel.clone();
        let _guard = cancelled.clone().drop_guard();
        let (sender, receiver) = oneshot::channel();
        {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            let permit = self.admit(*accepting)?;
            let shared = self.shared.clone();
            self.workers.spawn(async move {
                let _permit = permit;
                let result =
                    publication::add_api_key(&shared, &scope, registration, material).await;
                let _ = sender.send(result);
            });
        }
        tokio::select! {
            biased;
            _ = cancelled.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Error::PublicationUnknown),
            result = receiver => result.map_err(|_| Error::PublicationUnknown)?,
        }
    }

    /// Best-effort Sendblue contact registration (`POST /api/v2/contacts/verify`)
    /// so shared-line Sendblue plans accept the user's incoming pairing text.
    ///
    /// Strictly gated server-side: requires an active non-expired pending
    /// pairing in `sendblue_phone_pairings` for this exact `(user_id, phone)`
    /// in an active `assistant_channels_enabled` org, plus a per-user/per-phone
    /// rate limit.
    pub(super) async fn verify_sendblue_contact(
        &self,
        authority: CredentialMutationAuthority,
        phone_number: String,
    ) -> Result<bool, Error> {
        let trimmed = phone_number.trim();
        if !is_valid_e164(trimmed) {
            return Err(Error::InvalidInput);
        }
        let scope = Scope::new(authority, self.stop.child_token(), SIGN_IN_START_TIMEOUT)?;
        let user_id = scope.authority.user_id();
        if user_id.is_empty() || user_id.contains('|') {
            return Err(Error::Denied);
        }
        let has_pending: bool = scope
            .wait(
                sqlx::query_scalar(
                    "SELECT public.codewire_platform_lock_owner('user:sendblue_pending', $1)",
                )
                .bind(format!("{user_id}|{trimmed}"))
                .fetch_one(&self.shared.pool),
            )
            .await?
            .map_err(|error| {
                tracing::warn!(
                    %error,
                    "Sendblue pending pairing lookup failed"
                );
                Error::Unavailable
            })?;
        if !has_pending {
            return Err(Error::Denied);
        }
        {
            let mut limiter = self
                .shared
                .sendblue_verify_limiter
                .lock()
                .map_err(|_| Error::Unavailable)?;
            if !limiter.admit(user_id, trimmed, tokio::time::Instant::now()) {
                return Err(Error::Denied);
            }
        }
        let platform_key = std::env::var("CODEWIRE_SENDBLUE_API_KEY_ID")
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or(Error::Unavailable)?;
        let platform_secret = std::env::var("CODEWIRE_SENDBLUE_API_SECRET_KEY")
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or(Error::Unavailable)?;

        match codewire_credential_broker::messaging::verify_sendblue_contact(
            &platform_key,
            &platform_secret,
            trimmed,
        )
        .await
        {
            Ok(accepted) => Ok(accepted),
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    "Sendblue contacts/verify request failed (continuing pairing)"
                );
                Ok(false)
            }
        }
    }
}

const SENDBLUE_PAIRING_VERIFIED_CHANNEL: &str = "codewire_sendblue_pairing_verified";
const SENDBLUE_PAIRING_CONFIRMATION_TEXT: &str = "Codewire: phone verified. Return to Codewire and click \"I've sent the text\" to finish connecting iMessage.";

/// Spawns a background Postgres `LISTEN` task that replies immediately via
/// Sendblue when `codewire-orchestration` verifies a text-first pairing code.
///
/// Sendblue API keys remain isolated inside `codewire-credential-service`. Each
/// notification is claimed atomically via
/// `public.codewire_platform_lock_owner('sendblue:claim_confirmation', ...)` so
/// at most one replica sends the confirmation text.
pub(crate) fn spawn_sendblue_pairing_confirmation_listener(
    pool: sqlx::PgPool,
    stop: tokio_util::sync::CancellationToken,
) {
    let platform_key = std::env::var("CODEWIRE_SENDBLUE_API_KEY_ID")
        .ok()
        .filter(|v| !v.is_empty());
    let platform_secret = std::env::var("CODEWIRE_SENDBLUE_API_SECRET_KEY")
        .ok()
        .filter(|v| !v.is_empty());
    let (Some(api_key_id), Some(api_secret_key)) = (platform_key, platform_secret) else {
        return;
    };
    let from_number = std::env::var("CODEWIRE_SENDBLUE_FROM_NUMBER")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| is_valid_e164(v));

    tokio::spawn(async move {
        loop {
            if stop.is_cancelled() {
                return;
            }
            let mut listener = match sqlx::postgres::PgListener::connect_with(&pool).await {
                Ok(listener) => listener,
                Err(error) => {
                    tracing::warn!(%error, "Sendblue confirmation listener failed to connect to Postgres");
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                    }
                }
            };
            if let Err(error) = listener.listen(SENDBLUE_PAIRING_VERIFIED_CHANNEL).await {
                tracing::warn!(%error, "Sendblue confirmation listener failed to LISTEN");
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                }
            }
            loop {
                let notification = tokio::select! {
                    _ = stop.cancelled() => return,
                    received = listener.recv() => match received {
                        Ok(n) => n,
                        Err(error) => {
                            tracing::warn!(%error, "Sendblue confirmation listener disconnected");
                            break;
                        }
                    }
                };
                let payload = notification.payload().trim().to_owned();
                let Some((pairing_id, phone)) = payload.split_once('|') else {
                    continue;
                };
                if pairing_id.is_empty() || !is_valid_e164(phone) {
                    continue;
                }
                let claimed = match sqlx::query_scalar::<_, bool>(
                    "SELECT public.codewire_platform_lock_owner('sendblue:claim_confirmation', $1)",
                )
                .bind(&payload)
                .fetch_one(&pool)
                .await
                {
                    Ok(claimed) => claimed,
                    Err(error) => {
                        tracing::warn!(%error, "Sendblue confirmation claim query failed");
                        continue;
                    }
                };
                if !claimed {
                    continue;
                }
                let api_key_id = api_key_id.clone();
                let api_secret_key = api_secret_key.clone();
                let from_number = from_number.clone();
                let to_phone = phone.to_owned();
                tokio::spawn(async move {
                    match codewire_credential_broker::messaging::send_sendblue_message(
                        &api_key_id,
                        &api_secret_key,
                        &to_phone,
                        from_number.as_deref(),
                        SENDBLUE_PAIRING_CONFIRMATION_TEXT,
                    )
                    .await
                    {
                        Ok(true) => {
                            tracing::info!("sent Sendblue pairing verification confirmation reply");
                        }
                        Ok(false) => {
                            tracing::warn!(
                                "Sendblue pairing confirmation reply was not accepted by upstream"
                            );
                        }
                        Err(error) => {
                            tracing::warn!(%error, "Sendblue pairing confirmation reply failed");
                        }
                    }
                });
            }
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    });
}

async fn run_gmail_complete(
    shared: Arc<Shared>,
    scope: &Scope,
    name: String,
    handle: Zeroizing<String>,
    pasted: Zeroizing<String>,
    replacement: Option<(CredentialId, u64)>,
) -> Result<CredentialMetadata, Error> {
    let inner = scope
        .wait(open_handle(
            &shared,
            &scope.owner,
            &handle,
            GMAIL_HANDLE_VERSION,
            GMAIL_HANDLE_PURPOSE,
            GMAIL_SIGN_IN_LIFETIME.as_secs(),
        ))
        .await??;
    drop(handle);
    let target = enrollment_target(
        &shared,
        scope,
        "gmail",
        CredentialAuthKind::OAuth,
        name,
        replacement,
    )
    .await?;
    let sign_in = shared
        .gmail_sign_in
        .as_ref()
        .ok_or(Error::GmailOAuthNotConfigured)?;
    let import = scope
        .wait(sign_in.complete(&inner, &pasted))
        .await?
        .map_err(gmail_sign_in_error)?;
    drop(pasted);
    drop(inner);
    let mut completed = Completed::Gmail(Some(import));
    publication::enroll(&shared, scope, &mut completed, target)
        .await
        .result
}

async fn run_slack_complete(
    shared: Arc<Shared>,
    scope: &Scope,
    name: String,
    handle: Zeroizing<String>,
    pasted: Zeroizing<String>,
    replacement: Option<(CredentialId, u64)>,
) -> Result<CredentialMetadata, Error> {
    let inner = scope
        .wait(open_handle(
            &shared,
            &scope.owner,
            &handle,
            SLACK_HANDLE_VERSION,
            SLACK_HANDLE_PURPOSE,
            SLACK_SIGN_IN_LIFETIME.as_secs(),
        ))
        .await??;
    drop(handle);
    let target = enrollment_target(
        &shared,
        scope,
        "slack",
        CredentialAuthKind::OAuth,
        name,
        replacement,
    )
    .await?;
    let sign_in = shared
        .slack_sign_in
        .as_ref()
        .ok_or(Error::SlackOAuthNotConfigured)?;
    let import = scope
        .wait(sign_in.complete(&inner, &pasted))
        .await?
        .map_err(slack_sign_in_error)?;
    drop(pasted);
    drop(inner);
    let mut completed = Completed::Slack(Some(import));
    publication::enroll(&shared, scope, &mut completed, target)
        .await
        .result
}

async fn run_notion_complete(
    shared: Arc<Shared>,
    scope: &Scope,
    name: String,
    handle: Zeroizing<String>,
    pasted: Zeroizing<String>,
    replacement: Option<(CredentialId, u64)>,
) -> Result<CredentialMetadata, Error> {
    let inner = scope
        .wait(open_handle(
            &shared,
            &scope.owner,
            &handle,
            NOTION_HANDLE_VERSION,
            NOTION_HANDLE_PURPOSE,
            NOTION_SIGN_IN_LIFETIME.as_secs(),
        ))
        .await??;
    drop(handle);
    let target = enrollment_target(
        &shared,
        scope,
        "notion",
        CredentialAuthKind::OAuth,
        name,
        replacement,
    )
    .await?;
    let sign_in = shared
        .notion_sign_in
        .as_ref()
        .ok_or(Error::NotionOAuthNotConfigured)?;
    let import = scope
        .wait(sign_in.complete(&inner, &pasted))
        .await?
        .map_err(notion_sign_in_error)?;
    drop(pasted);
    drop(inner);
    let mut completed = Completed::Notion(Some(import));
    publication::enroll(&shared, scope, &mut completed, target)
        .await
        .result
}

fn check_handle_issued_at(
    handle: &str,
    version: &str,
    lifetime_secs: u64,
    now: u64,
) -> Result<u64, Error> {
    let mut parts = handle.splitn(3, '.');
    let (Some(ver), Some(issued), Some(sealed)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::InvalidInput);
    };
    if ver != version || sealed.is_empty() {
        return Err(Error::InvalidInput);
    }
    let issued_at: u64 = issued
        .parse()
        .ok()
        .filter(|v: &u64| v.to_string() == issued && *v > 0)
        .ok_or(Error::InvalidInput)?;
    if issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECONDS) {
        return Err(Error::InvalidInput);
    }
    if now >= issued_at.saturating_add(lifetime_secs) {
        return Err(Error::EnrollmentExpired);
    }
    Ok(issued_at)
}

async fn open_handle(
    shared: &Shared,
    owner: &Owner,
    handle: &str,
    version: &str,
    purpose: &str,
    lifetime_secs: u64,
) -> Result<Zeroizing<String>, Error> {
    let issued_at = check_handle_issued_at(handle, version, lifetime_secs, unix_now()?)?;
    let sealed = handle.splitn(3, '.').nth(2).ok_or(Error::InvalidInput)?;
    let binding = issued_at.to_string();
    let plain = shared
        .store
        .open_transient(owner, purpose, &binding, sealed)
        .await
        .map_err(|_| Error::InvalidInput)?;
    let text = String::from_utf8(plain.to_vec()).map_err(|_| Error::InvalidInput)?;
    Ok(Zeroizing::new(text))
}

fn gmail_sign_in_error(error: GmailSignInError) -> Error {
    match error {
        GmailSignInError::InvalidCode => Error::InvalidInput,
        GmailSignInError::Expired => Error::EnrollmentExpired,
        GmailSignInError::Unavailable => Error::Unavailable,
        GmailSignInError::Denied | GmailSignInError::InvalidResponse => Error::EnrollmentFailed,
    }
}

fn slack_sign_in_error(error: SlackSignInError) -> Error {
    match error {
        SlackSignInError::InvalidCode => Error::InvalidInput,
        SlackSignInError::Expired => Error::EnrollmentExpired,
        SlackSignInError::Unavailable => Error::Unavailable,
        SlackSignInError::Denied | SlackSignInError::InvalidResponse => Error::EnrollmentFailed,
    }
}

fn notion_sign_in_error(error: NotionSignInError) -> Error {
    match error {
        NotionSignInError::InvalidCode => Error::InvalidInput,
        NotionSignInError::Expired => Error::EnrollmentExpired,
        NotionSignInError::Unavailable => Error::Unavailable,
        NotionSignInError::Denied | NotionSignInError::InvalidResponse => Error::EnrollmentFailed,
    }
}
