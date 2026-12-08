//! Who did something, as an event records them (SPEC.md "Sandbox audit log",
//! "The actor"): an API key by its id and name, or a person by their id,
//! email and role in the Sandbox's organization at the time.

use codewire_server_core::auth::{AuthUser, CredentialContext};
use codewire_server_core::org::user_org_role;
use sqlx::PgPool;

use super::event::{Actor, Role};

/// Zero-query audit actor for an API key whose display name was loaded during
/// authentication (#7140).
pub fn api_key_actor(credential: Option<&CredentialContext>) -> Option<Actor> {
    match credential {
        Some(CredentialContext::ApiKey {
            key_id,
            key_name: Some(name),
            ..
        }) => Some(Actor::ApiKey {
            id: key_id.clone(),
            name: name.clone(),
        }),
        _ => None,
    }
}

/// The actor of a request by `user` with `credential` in `org_id`. A read
/// that fails leaves a field empty rather than losing the event; a person
/// who isn't a member and is a Codewire admin is staff ("Staff access").
pub async fn actor(
    pool: &PgPool,
    user: &AuthUser,
    credential: Option<&CredentialContext>,
    org_id: &str,
) -> Actor {
    if let Some(actor) = api_key_actor(credential) {
        return actor;
    }
    if let Some(CredentialContext::ApiKey { key_id, .. }) = credential {
        let name: Option<String> = sqlx::query_scalar("SELECT name FROM api_keys WHERE id = $1")
            .bind(key_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
        return Actor::ApiKey {
            id: key_id.clone(),
            name: name.unwrap_or_default(),
        };
    }
    let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(&user.user_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
    let role = match user_org_role(pool, user, org_id).await {
        Ok(Some(role)) => Role::from_org_role(&role).unwrap_or(Role::Member),
        _ if user.is_admin => Role::Staff,
        _ => Role::Member,
    };
    Actor::User {
        id: user.user_id.clone(),
        email: email.unwrap_or_default(),
        role,
    }
}
