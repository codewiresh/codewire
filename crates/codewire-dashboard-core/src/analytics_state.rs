//! Analytics configuration and per-request task-local state shared between
//! authentication/config primitives and the dashboard's HTML tagging middleware.

use std::sync::{Mutex, PoisonError};

use anyhow::{Context as _, bail};
use url::Url;

/// What the tag needs: where it sends, the website it counts for, and the
/// one host it may send from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Analytics {
    pub origin: String,
    pub website_id: String,
    pub domain: String,
}

tokio::task_local! {
    pub static AUTHENTICATED_USER: Mutex<Option<String>>;
    pub static AD_CLICK_CAPTURED: Mutex<bool>;
}

/// Records the authenticated account's immutable identifier for the active
/// request so `tag_pages` can pass it to `umami.identify` on uncached
/// signed-in pages.
pub fn record_authenticated_user(user_id: &str) {
    if user_id.is_empty() {
        return;
    }
    // Outside `tag_pages` (for example unit tests or unconfigured deployments),
    // no task-local slot is bound and discarding the AccessError is expected.
    let _ = AUTHENTICATED_USER.try_with(|slot| {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(user_id.to_owned());
    });
}

/// Marks that `cw_ad_click` was persisted to the identity service during the
/// active request so `tag_pages` clears the cookie on the response.
pub fn mark_ad_click_captured() {
    let _ = AD_CLICK_CAPTURED.try_with(|slot| {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = true;
    });
}

/// Both values or neither, like the Updates page's: one without the other
/// is a half-configured deployment, which refuses to start. The tag sends
/// only from the public origin's host, so a copy of the configuration on
/// another deployment counts nothing.
pub fn parse(
    origin: Option<String>,
    website_id: Option<String>,
    public_origin: &str,
) -> anyhow::Result<Option<Analytics>> {
    let (origin, website_id) = match (origin, website_id) {
        (None, None) => return Ok(None),
        (Some(origin), Some(website_id)) => (origin, website_id),
        _ => bail!(
            "CODEWIRE_ANALYTICS_ORIGIN and CODEWIRE_ANALYTICS_WEBSITE_ID are set together or not at all"
        ),
    };
    let (_, origin) = crate::config::parse_origin("CODEWIRE_ANALYTICS_ORIGIN", origin)?;
    if !origin.starts_with("https://") {
        bail!("CODEWIRE_ANALYTICS_ORIGIN must be an https:// origin");
    }
    let website_id = website_id.trim().to_ascii_lowercase();
    if !is_uuid(&website_id) {
        bail!("CODEWIRE_ANALYTICS_WEBSITE_ID must be an Umami website ID, a UUID");
    }
    let domain = Url::parse(public_origin)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .context("CODEWIRE_PUBLIC_ORIGIN has no host for the analytics tag")?;
    Ok(Some(Analytics {
        origin,
        website_id,
        domain,
    }))
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, c)| match index {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}
