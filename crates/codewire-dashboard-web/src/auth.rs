use axum::http::{HeaderMap, StatusCode, header};
use serde::Deserialize;

use crate::{
    error::WebError,
    security::{canonical_cookie, cookie_value},
    state::AppState,
};

#[derive(Debug, Deserialize)]
struct IdentityEnvelope {
    user: Option<IdentityUser>,
    #[serde(default)]
    skip_2fa_setup: bool,
}

fn default_onboarding_completed() -> bool {
    true
}

fn default_cloud_activated() -> bool {
    true
}

fn default_marketing_opt_in() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct IdentityUser {
    pub(crate) id: String,
    email: String,
    name: Option<String>,
    #[serde(default)]
    pub(crate) is_admin: bool,
    #[serde(default)]
    two_factor_enabled: bool,
    #[serde(default)]
    email_verified: bool,
    /// The account's CLI has signed in through the device sign-in at least
    /// once. An identity provider that does not say is read as not yet.
    #[serde(default)]
    cli_signed_in: bool,
    /// Whether the account has finished (or predates) first-run onboarding (#6659).
    /// Defaults to `true` when omitted so older IdP responses and existing test
    /// fixtures keep landing directly on the dashboard.
    #[serde(default = "default_onboarding_completed")]
    onboarding_completed: bool,
    /// Whether cloud sandboxes are activated (`users.cloud_activated_at IS NOT NULL`).
    /// Defaults to `true` when omitted so older IdP responses and existing test
    /// fixtures skip capacity waiting screens.
    #[serde(default = "default_cloud_activated")]
    cloud_activated: bool,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    preferred_locale: Option<String>,
    /// Whether the user is opted in to Codewire product-updates newsletters.
    /// Defaults to `true` when omitted by older IdP responses or fixtures.
    #[serde(default = "default_marketing_opt_in")]
    marketing_opt_in: bool,
    #[serde(skip)]
    skip_2fa_setup: bool,
}

impl IdentityUser {
    pub(crate) fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(&self.email)
    }

    pub(crate) fn email(&self) -> &str {
        &self.email
    }

    pub(crate) fn two_factor_enabled(&self) -> bool {
        self.two_factor_enabled
    }

    pub(crate) fn email_verified(&self) -> bool {
        self.email_verified
    }

    pub(crate) fn cli_signed_in(&self) -> bool {
        self.cli_signed_in
    }

    pub(crate) fn onboarding_completed(&self) -> bool {
        self.onboarding_completed
    }

    pub(crate) fn cloud_activated(&self) -> bool {
        self.cloud_activated
    }

    pub(crate) fn created_at(&self) -> &str {
        &self.created_at
    }

    pub(crate) fn preferred_locale(&self) -> Option<crate::i18n::Locale> {
        self.preferred_locale
            .as_deref()
            .and_then(crate::i18n::Locale::from_code)
    }

    pub(crate) fn marketing_opt_in(&self) -> bool {
        self.marketing_opt_in
    }
}

pub(crate) async fn authenticated_identity(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<IdentityUser, WebError> {
    let cookie = canonical_cookie(headers).map_err(|()| WebError::Unauthorized)?;
    let key = crate::singleflight::cookie_flight_key(cookie.as_bytes());
    let user = state
        .identity_flight
        .run(key, || {
            let cookie = cookie.clone();
            async move {
                let response = state
                    .http
                    .get(format!(
                        "{}/api/auth/get-session",
                        state.identity_origin_string
                    ))
                    .headers(crate::transport::trace_context())
                    .header(header::COOKIE, cookie)
                    .send()
                    .await
                    .map_err(|_| crate::singleflight::CoalescedError::IdentityUnavailable)?;
                if response.status() == StatusCode::UNAUTHORIZED {
                    return Err(crate::singleflight::CoalescedError::Unauthorized);
                }
                if !response.status().is_success() {
                    return Err(crate::singleflight::CoalescedError::IdentityUnavailable);
                }
                let envelope = response
                    .json::<Option<IdentityEnvelope>>()
                    .await
                    .map_err(|_| crate::singleflight::CoalescedError::IdentityUnavailable)?;
                identity_from_envelope(envelope)
                    .map_err(|err| crate::singleflight::CoalescedError::from(&err))
            }
        })
        .await
        .map_err(WebError::from)?;
    crate::analytics::record_authenticated_user(&user.id);
    if let Some(raw_ad_click) = cookie_value(
        headers,
        codewire_server_core::ad_click::AD_CLICK_COOKIE_NAME,
    ) && codewire_server_core::ad_click::parse_ad_click(raw_ad_click).is_some()
    {
        persist_session_ad_click(state, &cookie, raw_ad_click).await;
    }
    Ok(user)
}

async fn persist_session_ad_click(
    state: &AppState,
    cookie: &header::HeaderValue,
    raw_ad_click: &str,
) {
    let url = format!(
        "{}/api/auth/ad-click",
        state.identity_origin_string.trim_end_matches('/')
    );
    let Ok(response) = state
        .http
        .post(url)
        .headers(crate::transport::trace_context())
        .header(header::COOKIE, cookie.clone())
        .header(header::ORIGIN, &state.public_origin)
        .json(&serde_json::json!({ "ad_click": raw_ad_click }))
        .send()
        .await
    else {
        return;
    };
    if response.status().is_success() {
        crate::analytics::mark_ad_click_captured();
    }
}

fn identity_from_envelope(envelope: Option<IdentityEnvelope>) -> Result<IdentityUser, WebError> {
    // The IdP's optional-session endpoint returns HTTP 200 JSON null when
    // a session is absent or revoked. That is lost authority, not an outage.
    let envelope = envelope.ok_or(WebError::Unauthorized)?;
    let mut user = envelope.user.ok_or(WebError::Unauthorized)?;
    user.skip_2fa_setup = envelope.skip_2fa_setup;
    Ok(user)
}

pub(crate) fn enforce_two_factor(identity: &IdentityUser) -> Result<(), WebError> {
    if identity.two_factor_enabled || identity.skip_2fa_setup {
        Ok(())
    } else {
        Err(WebError::TwoFactorRequired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_optional_identity_session_is_unauthorized() {
        for body in ["null", r#"{"user":null}"#] {
            let envelope = serde_json::from_str::<Option<IdentityEnvelope>>(body).unwrap();
            assert!(matches!(
                identity_from_envelope(envelope),
                Err(WebError::Unauthorized)
            ));
        }
    }

    #[test]
    fn optional_identity_preserves_user_and_two_factor_projection() {
        for enabled in [false, true] {
            for skip_setup in [None, Some(false), Some(true)] {
                let mut body = serde_json::json!({
                    "user": { "id": "synthetic-account", "email": "synthetic@example.test",
                        "name": "Synthetic user", "two_factor_enabled": enabled }
                });
                if let Some(skip) = skip_setup {
                    body["skip_2fa_setup"] = serde_json::json!(skip);
                }
                let envelope = serde_json::from_value::<Option<IdentityEnvelope>>(body).unwrap();
                let user = identity_from_envelope(envelope).unwrap();
                assert_eq!(user.id, "synthetic-account");
                assert_eq!(user.email(), "synthetic@example.test");
                assert_eq!(user.display_name(), "Synthetic user");
                assert_eq!(user.two_factor_enabled(), enabled);
                assert_eq!(
                    enforce_two_factor(&user).is_ok(),
                    enabled || skip_setup.unwrap_or(false)
                );
            }
        }
    }

    #[test]
    fn malformed_optional_identity_is_not_an_absent_session() {
        for body in [
            "",
            "false",
            r#"{"user":{"email":"synthetic@example.test"}}"#,
        ] {
            assert!(serde_json::from_str::<Option<IdentityEnvelope>>(body).is_err());
        }
    }

    #[test]
    fn terminal_storage_identity_uses_the_immutable_idp_id() {
        let user: IdentityUser = serde_json::from_value(serde_json::json!({
            "id": "immutable-account-id", "name": "Changeable name",
            "email": "changeable@example.test"
        }))
        .unwrap();
        assert_eq!(user.id, "immutable-account-id");
        assert!(
            serde_json::from_value::<IdentityUser>(serde_json::json!({
                "name": "Changeable name", "email": "changeable@example.test"
            }))
            .is_err()
        );
    }

    /// The Get started checklist's "Install the CLI" reads the session's
    /// `cli_signed_in`; an identity provider that does not send it yet means
    /// not yet.
    #[test]
    fn the_cli_sign_in_is_read_from_the_session_and_defaults_to_not_yet() {
        let user = |extra: serde_json::Value| {
            let mut body =
                serde_json::json!({"id": "synthetic-account", "email": "synthetic@example.test"});
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<IdentityUser>(body).unwrap()
        };
        assert!(!user(serde_json::json!({})).cli_signed_in());
        assert!(!user(serde_json::json!({"cli_signed_in": false})).cli_signed_in());
        assert!(user(serde_json::json!({"cli_signed_in": true})).cli_signed_in());
    }

    #[test]
    fn two_factor_gate_preserves_the_identity_opt_out() {
        let mut user = IdentityUser {
            id: "synthetic-account".into(),
            email: "user@example.test".into(),
            name: None,
            is_admin: false,
            two_factor_enabled: false,
            email_verified: false,
            cli_signed_in: false,
            onboarding_completed: true,
            cloud_activated: true,
            created_at: String::new(),
            preferred_locale: None,
            marketing_opt_in: true,
            skip_2fa_setup: false,
        };
        assert!(matches!(
            enforce_two_factor(&user),
            Err(WebError::TwoFactorRequired)
        ));
        user.skip_2fa_setup = true;
        assert!(enforce_two_factor(&user).is_ok());
    }
}
