//! Named rate limits over the shared `rate_limit` table (#3297).
//!
//! One counter serves every limit: [`consume`] is a single atomic statement
//! on the caller's connection, so concurrent requests can't overshoot and a
//! caller inside a transaction counts inside it. Each [`Limit`] has a code
//! default; a platform admin may set a global count for it, and a per-user
//! count where it is counted per user. The count in force is the user's,
//! else the global one, else the default ([`max_in_force`]). Windows stay in
//! code. A database error is an error: callers refuse, never let a request
//! through (#3256).

use sqlx::PgConnection;
use time::{OffsetDateTime, UtcOffset};

mod batch;
pub mod valkey;
pub use batch::{
    take_for_org_batched_with_default, take_for_user_batched, take_for_user_batched_for_tier,
    take_for_user_batched_with_default, take_for_user_in_org_batched_with_default,
};
pub use valkey::{
    VALKEY_RATE_LIMIT_PASSWORD_ENV, VALKEY_RATE_LIMIT_URL_ALIAS_ENV, VALKEY_RATE_LIMIT_URL_ENV,
    ValkeyEndpoint, ValkeyRateLimitError, ValkeyRateLimiter, expose_valkey_limits,
    global_valkey_rate_limiter, take_for_user_and_org_with_valkey_fallback,
    take_for_user_with_valkey_fallback, take_pair_for_user_and_org_with_valkey_fallback,
    take_pair_for_user_with_valkey_fallback,
};

/// Subject prefix inside `rate_limit.key` (`<key_prefix>:org:<org_id>`) that
/// separates per-organization counters from per-user counters.
pub const ORG_SUBJECT_PREFIX: &str = "org:";

/// Organization billing tier that selects a tier-aware limit's fallback code
/// default when neither `rate_limit_overrides` nor `rate_limit_settings`
/// applies (#7338).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultTier {
    /// Free organization with no saved payment method, no active paid plan,
    /// and no billing exemption.
    Free,
    /// Organization with a saved payment card, an active paid plan
    /// (`payg`, `pro`, `max`), or billing exemption.
    Paid,
}

/// A named limit: at most `default_max` requests per `window_secs`, counted
/// under keys `<key_prefix>:<subject>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    /// The name an admin sees and a setting or override is stored under.
    pub name: &'static str,
    /// The `rate_limit` key prefix. Kept from before named limits, so counts
    /// carry over.
    pub key_prefix: &'static str,
    pub window_secs: i64,
    pub default_max: i32,
    /// Higher fallback default for [`DefaultTier::Paid`] organizations when no
    /// per-user override or global setting is configured (#7338). `None` keeps
    /// `default_max` for every tier.
    pub paid_default_max: Option<i32>,
    /// Counted per user, so a per-user override applies.
    pub per_user: bool,
    /// Counted per organization, so a per-organization override applies.
    pub per_org: bool,
}

impl Limit {
    /// The `rate_limit` key for `subject`, such as a user id.
    pub fn key(&self, subject: &str) -> String {
        format!("{}:{subject}", self.key_prefix)
    }

    /// The `rate_limit` key for organization `org_id`, namespaced under
    /// [`ORG_SUBJECT_PREFIX`] so it never collides with per-user keys.
    pub fn org_key(&self, org_id: &str) -> String {
        format!("{}:{ORG_SUBJECT_PREFIX}{org_id}", self.key_prefix)
    }

    /// The code default for `tier` when neither `rate_limit_overrides` nor
    /// `rate_limit_settings` specifies a count.
    pub const fn default_max_for_tier(&self, tier: DefaultTier) -> i32 {
        match (tier, self.paid_default_max) {
            (DefaultTier::Paid, Some(paid_max)) => paid_max,
            _ => self.default_max,
        }
    }
}

/// Sandbox creates per user: 10/min for free/no-card organizations (#3297),
/// 120/min for paid, card-on-file, or billing-exempt organizations (#7338).
pub const SANDBOX_CREATE: Limit = Limit {
    name: "sandbox_create",
    key_prefix: "env_create",
    window_secs: 60,
    default_max: 10,
    paid_default_max: Some(120),
    per_user: true,
    per_org: true,
};

/// Sandbox creates per user in an hour (#3297 item 17, #7338): 60/hr for
/// free/no-card organizations, 1,000/hr for paid, card-on-file, or
/// billing-exempt organizations.
pub const SANDBOX_CREATE_HOURLY: Limit = Limit {
    name: "sandbox_create_hourly",
    key_prefix: "env_create_hourly",
    window_secs: 3_600,
    default_max: 60,
    paid_default_max: Some(1_000),
    per_user: true,
    per_org: true,
};

/// Sandbox starts per user, as before named limits.
pub const SANDBOX_START: Limit = Limit {
    name: "sandbox_start",
    key_prefix: "env_start",
    window_secs: 60,
    default_max: 10,
    paid_default_max: None,
    per_user: true,
    per_org: true,
};

/// Snapshot creates per user, as before named limits.
pub const SNAPSHOT_CREATE: Limit = Limit {
    name: "snapshot_create",
    key_prefix: "snapshot_create",
    window_secs: 60,
    default_max: 10,
    paid_default_max: None,
    per_user: true,
    per_org: true,
};

/// In-place checkpoint restores per user (#6819). Not in [`LIMITS`], so no
/// admin setting can disable it.
pub const ENVIRONMENT_RESTORE: Limit = Limit {
    name: "environment_restore",
    key_prefix: "env_restore",
    window_secs: 60,
    default_max: 10,
    paid_default_max: None,
    per_user: true,
    per_org: false,
};

/// Account deletions one admin may ask for in an hour (#4541). Not in
/// [`LIMITS`], so no admin setting or override can raise it: it bounds what a
/// stolen admin session can do.
pub const ADMIN_ACCOUNT_DELETE: Limit = Limit {
    name: "admin_account_delete",
    key_prefix: "admin_account_delete",
    window_secs: 3_600,
    default_max: 10,
    paid_default_max: None,
    per_user: true,
    per_org: false,
};

/// Organization deletions one admin may ask for in an hour (#4541). Not in
/// [`LIMITS`], so no admin setting or override can raise it: it bounds what a
/// stolen admin session can do.
pub const ADMIN_ORGANIZATION_DELETE: Limit = Limit {
    name: "admin_organization_delete",
    key_prefix: "admin_organization_delete",
    window_secs: 3_600,
    default_max: 10,
    paid_default_max: None,
    per_user: true,
    per_org: false,
};

/// User tokens one user may exchange in an hour (#5688). `cw auth token` is
/// run by hand or once per script start; a loop minting tokens is not a use.
/// Not in [`LIMITS`]: no setting raises it.
pub const USER_TOKEN_ISSUE: Limit = Limit {
    name: "user_token_issue",
    key_prefix: "user_token_issue",
    window_secs: 3_600,
    default_max: 30,
    paid_default_max: None,
    per_user: true,
    per_org: false,
};

/// Card setups one organization may start in an hour (#4750). Adding a card
/// takes one or two tries; a SetupIntent per try is what card testing with
/// stolen cards needs many of. Not in [`LIMITS`]: no setting raises it.
pub const CARD_SETUP_ORGANIZATION: Limit = Limit {
    name: "card_setup_organization",
    key_prefix: "card_setup_org",
    window_secs: 3_600,
    default_max: 10,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Card setups one user may start in a day, across all their organizations
/// (#4750), so making more organizations doesn't make more tries. Not in
/// [`LIMITS`]: no setting raises it.
pub const CARD_SETUP_USER: Limit = Limit {
    name: "card_setup_user",
    key_prefix: "card_setup_user",
    window_secs: 86_400,
    default_max: 20,
    paid_default_max: None,
    per_user: true,
    per_org: false,
};

/// Card setups started from one client address in an hour (#4901): an IPv4
/// address or an IPv6 /64, counted under a keyed hash of it, across every
/// account and organization on it, after [`CARD_SETUP_ORGANIZATION`] and
/// [`CARD_SETUP_USER`]. Sixty lets an office or a class on one network, who
/// may sign up together under [`SIGNUP_ADDRESS`], each save a card in one or
/// two tries, while one machine with many accounts still can't test cards
/// without bound. In [`LIMITS`], so an operator can raise it for a larger
/// group behind one address.
pub const CARD_SETUP_ADDRESS: Limit = Limit {
    name: "card_setup_address",
    key_prefix: "card_setup_address",
    window_secs: 3_600,
    default_max: 60,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Email and provider sign-ups across the whole site (#3297), counted after
/// [`SIGNUP_ADDRESS`] and before any account is looked up.
pub const SIGNUP: Limit = Limit {
    name: "signup",
    key_prefix: "signup",
    window_secs: 3_600,
    default_max: 100,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Email and provider sign-ups from one client address (#3297): an IPv4
/// address or an IPv6 /64, counted under a keyed hash of it. Only the edge
/// and the dashboard can reach the IdP to write the address it counts.
/// Thirty an hour lets an office or a class on one network sign up together,
/// which the owner called "totally possible" (2026-11-14, #3297), while one
/// machine still can't create accounts without bound.
pub const SIGNUP_ADDRESS: Limit = Limit {
    name: "signup_address",
    key_prefix: "signup_address",
    window_secs: 3_600,
    default_max: 30,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Organizations one user creates in a day (#3297 item 17). Each new
/// organization comes with its own quota, so an unbounded number of them
/// multiplies what one account can run.
pub const ORG_CREATE: Limit = Limit {
    name: "org_create",
    key_prefix: "org_create",
    window_secs: 86_400,
    default_max: 5,
    paid_default_max: None,
    per_user: true,
    per_org: false,
};

/// Password-reset email to one address (#3297 item 11): the reset link, or,
/// for an account that signs in only with GitHub or Google, how it signs in.
/// Counted under a SHA-256 of the lowercased address, so a stranger can't
/// mail-bomb an address through "Forgot password".
pub const MAIL_PASSWORD_RESET: Limit = Limit {
    name: "mail_password_reset",
    key_prefix: "mail_password_reset",
    window_secs: 3_600,
    default_max: 3,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Verification email to one address (#3297 item 11): sent at sign-up, again
/// when the same sign-up is repeated, from the "Check your email" page, or when
/// a signed-in account asks. Counted as [`MAIL_PASSWORD_RESET`] is.
pub const MAIL_VERIFICATION: Limit = Limit {
    name: "mail_verification",
    key_prefix: "mail_verification",
    window_secs: 3_600,
    default_max: 3,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Public invitation-link lookups per client address (#3840): a token is
/// unguessable, but a public read is still limited like the other public
/// auth routes.
pub const INVITATION_LOOKUP: Limit = Limit {
    name: "invitation_lookup",
    key_prefix: "invitation_lookup",
    window_secs: 60,
    default_max: 30,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// The operator's sign-up notices (#5358), counted site-wide under one
/// subject at this fixed count, which no setting raises: it bounds an inbox,
/// not a person, so it is not among [`LIMITS`].
pub const OPERATOR_NOTICE: Limit = Limit {
    name: "operator_notice",
    key_prefix: "operator_notice",
    window_secs: 3_600,
    default_max: 10,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// The operator's feedback emails (#5466), counted like
/// [`OPERATOR_NOTICE`] but apart from it, so sign-ups never use up
/// feedback's emails or the other way round.
pub const OPERATOR_FEEDBACK_NOTICE: Limit = Limit {
    name: "operator_feedback_notice",
    key_prefix: "operator_feedback_notice",
    window_secs: 3_600,
    default_max: 10,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Billing's credit purchase notices to the operator (#5358), counted like
/// [`OPERATOR_NOTICE`] but apart from it and from feedback.
pub const OPERATOR_PURCHASE_NOTICE: Limit = Limit {
    name: "operator_purchase_notice",
    key_prefix: "operator_purchase_notice",
    window_secs: 3_600,
    default_max: 10,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Audit rows written for one API key's permission refusals on one method
/// (#5688): at most one a minute, so a tight retry loop writes one row a
/// minute instead of flooding `audit_logs`. Not in [`LIMITS`]: no setting
/// raises it.
pub const API_KEY_REFUSED_AUDIT: Limit = Limit {
    name: "api_key_refused",
    key_prefix: "api_key_refused",
    window_secs: 60,
    default_max: 1,
    paid_default_max: None,
    per_user: false,
    per_org: false,
};

/// Every named limit, in the order an admin sees them.
/// Grouped reads of a Sandbox's audit log per user (#6189): every API key may
/// read the log, so the read that sums a range by subject is bounded per
/// person, a key counting against its creator. Not in [`LIMITS`]: it bounds
/// the database's work, so no setting raises it.
pub const AUDIT_GROUPED_READ: Limit = Limit {
    name: "audit_grouped_read",
    key_prefix: "audit_grouped_read",
    window_secs: 60,
    default_max: 30,
    paid_default_max: None,
    per_user: true,
    per_org: false,
};

pub const LIMITS: &[Limit] = &[
    SANDBOX_CREATE,
    SANDBOX_CREATE_HOURLY,
    SANDBOX_START,
    SNAPSHOT_CREATE,
    ORG_CREATE,
    SIGNUP,
    SIGNUP_ADDRESS,
    CARD_SETUP_ADDRESS,
    MAIL_PASSWORD_RESET,
    MAIL_VERIFICATION,
    INVITATION_LOOKUP,
];

/// Fixed security and operational limits that no admin setting or override may
/// raise or disable. Listed only so live window inspection knows their window
/// and fixed cap.
pub const FIXED_LIMITS: &[Limit] = &[
    ENVIRONMENT_RESTORE,
    ADMIN_ACCOUNT_DELETE,
    ADMIN_ORGANIZATION_DELETE,
    USER_TOKEN_ISSUE,
    CARD_SETUP_ORGANIZATION,
    CARD_SETUP_USER,
    OPERATOR_NOTICE,
    OPERATOR_FEEDBACK_NOTICE,
    OPERATOR_PURCHASE_NOTICE,
    API_KEY_REFUSED_AUDIT,
    AUDIT_GROUPED_READ,
];

/// Looks up one admin-configurable limit in [`LIMITS`] by its canonical name.
/// Fixed security caps outside [`LIMITS`] always return `None`.
pub fn configurable_limit(name: &str) -> Option<&'static Limit> {
    LIMITS.iter().find(|limit| limit.name == name)
}

/// Looks up any known limit by its `rate_limit.key` prefix, returning the
/// limit definition and whether it is admin-configurable (`true` for
/// [`LIMITS`], `false` for [`FIXED_LIMITS`]).
pub fn limit_by_key_prefix(key_prefix: &str) -> Option<(&'static Limit, bool)> {
    if let Some(limit) = LIMITS.iter().find(|limit| limit.key_prefix == key_prefix) {
        return Some((limit, true));
    }
    FIXED_LIMITS
        .iter()
        .find(|limit| limit.key_prefix == key_prefix)
        .map(|limit| (limit, false))
}

/// What [`consume`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    /// The requests counted in this window, this one included.
    pub count: i32,
    /// The count in force.
    pub max: i32,
    /// When the current window ends and the count starts again.
    pub resets_at: OffsetDateTime,
}

impl Decision {
    /// The refusal a person reads, naming the limit and when it resets:
    /// "at most 10 sandbox creates a minute; try again after 14:05:30 UTC".
    pub fn refusal(&self, what: &str, limit: &Limit) -> String {
        let utc = self.resets_at.to_offset(UtcOffset::UTC);
        format!(
            "at most {} {what} {}; try again after {:02}:{:02}:{:02} UTC",
            self.max,
            window_phrase(limit.window_secs),
            utc.hour(),
            utc.minute(),
            utc.second(),
        )
    }
}

impl Decision {
    /// Whole seconds from `now` until the window resets, for `Retry-After` and
    /// the IETF `RateLimit` `t` parameter: at least 1, so a client never
    /// retries at once.
    pub fn retry_after_secs(&self, now: OffsetDateTime) -> u64 {
        u64::try_from((self.resets_at - now).whole_seconds())
            .unwrap_or(0)
            .max(1)
    }

    /// Remaining quota units in the current window (0 when exhausted).
    pub fn remaining(&self) -> i32 {
        self.max.saturating_sub(self.count).max(0)
    }

    /// Formats the IETF `RateLimit-Policy` structured field value
    /// (`"<name>";q=<quota>;w=<window>`).
    pub fn ietf_policy_header(&self, limit: &Limit) -> String {
        format!(
            "\"{}\";q={};w={}",
            limit.name,
            self.max.max(0),
            limit.window_secs.max(1)
        )
    }

    /// Formats the IETF `RateLimit` structured field value
    /// (`"<name>";r=<remaining>;t=<reset-seconds>`).
    pub fn ietf_ratelimit_header(&self, limit: &Limit, now: OffsetDateTime) -> String {
        format!(
            "\"{}\";r={};t={}",
            limit.name,
            self.remaining(),
            self.retry_after_secs(now)
        )
    }

    /// Attaches IETF `RateLimit-Policy` and `RateLimit` headers (plus
    /// `Retry-After` when refused) to an HTTP response header map.
    pub fn apply_ietf_headers(
        &self,
        headers: &mut http::HeaderMap,
        limit: &Limit,
        now: OffsetDateTime,
    ) {
        if let Ok(policy) = http::HeaderValue::from_str(&self.ietf_policy_header(limit)) {
            headers.insert(RATELIMIT_POLICY_HEADER, policy);
        }
        if let Ok(state) = http::HeaderValue::from_str(&self.ietf_ratelimit_header(limit, now)) {
            headers.insert(RATELIMIT_HEADER, state);
        }
        if !self.allowed {
            headers.insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from(self.retry_after_secs(now)),
            );
        }
    }
}

/// IETF `RateLimit` response header (`draft-ietf-httpapi-ratelimit-headers`).
pub const RATELIMIT_HEADER: http::HeaderName = http::HeaderName::from_static("ratelimit");

/// IETF `RateLimit-Policy` response header (`draft-ietf-httpapi-ratelimit-headers`).
pub const RATELIMIT_POLICY_HEADER: http::HeaderName =
    http::HeaderName::from_static("ratelimit-policy");

/// Default IETF `RateLimit-Policy` value advertised on general API responses
/// when no endpoint-specific quota decision overrides it.
pub const DEFAULT_API_RATELIMIT_POLICY: http::HeaderValue =
    http::HeaderValue::from_static("\"default\";q=120;w=60");

/// Default IETF `RateLimit` value advertised on general API responses when no
/// endpoint-specific quota decision overrides it.
pub const DEFAULT_API_RATELIMIT: http::HeaderValue =
    http::HeaderValue::from_static("\"default\";r=119;t=60");

fn window_phrase(window_secs: i64) -> String {
    match window_secs {
        60 => "a minute".to_owned(),
        3_600 => "an hour".to_owned(),
        86_400 => "a day".to_owned(),
        seconds => format!("every {seconds} seconds"),
    }
}

/// Counts one request against `key` and says whether it may go ahead. One
/// statement on `connection`: inside a transaction it counts inside it, and
/// the caller's rollback undoes it. A refused request still counts; in a
/// fixed window that never extends the wait. The window starts at the first
/// request and resets once it has passed (#3923). A caller taking two keys
/// takes them in one fixed order, broader first, so two requests can't
/// deadlock on each other's rows.
pub async fn consume(
    connection: &mut PgConnection,
    key: &str,
    window_secs: i64,
    max: i32,
    now: OffsetDateTime,
) -> Result<Decision, sqlx::Error> {
    let now_ms = i64::try_from(now.unix_timestamp_nanos().div_euclid(1_000_000)).unwrap_or(0);
    let window_ms = window_secs.saturating_mul(1_000);
    let (count, window_start): (i32, i64) = sqlx::query_as(
        r#"INSERT INTO rate_limit (id, key, count, last_request)
           VALUES ($1, $2, 1, $3)
           ON CONFLICT (key) DO UPDATE SET
               count = CASE WHEN rate_limit.last_request < $4 THEN 1
                            ELSE rate_limit.count + 1 END,
               last_request = CASE WHEN rate_limit.last_request < $4 THEN $3
                                   ELSE rate_limit.last_request END
           RETURNING count, last_request"#,
    )
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(key)
    .bind(now_ms)
    .bind(now_ms - window_ms)
    .fetch_one(connection)
    .await?;
    let resets_at =
        from_unix_timestamp_millis(window_start.saturating_add(window_ms)).unwrap_or(now);
    Ok(Decision {
        allowed: count <= max,
        count,
        max,
        resets_at,
    })
}

/// The count in force for `limit`: `user_id`'s override where the limit is
/// counted per user, else the admin's global count, else the free default.
pub async fn max_in_force(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: Option<&str>,
) -> Result<i32, sqlx::Error> {
    max_in_force_for_tier(connection, limit, user_id, DefaultTier::Free).await
}

/// The count in force for `limit` and `tier`: `user_id`'s override where the
/// limit is counted per user, else the admin's global count, else the tier's
/// code default ([`Limit::default_max_for_tier`]).
pub async fn max_in_force_for_tier(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: Option<&str>,
    tier: DefaultTier,
) -> Result<i32, sqlx::Error> {
    max_in_force_with_default(connection, limit, user_id, limit.default_max_for_tier(tier)).await
}

/// The count in force for `limit` with an explicit fallback `default_max`
/// (#7536): `user_id`'s override where the limit is counted per user, else the
/// admin's global count, else `default_max`.
pub async fn max_in_force_with_default(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: Option<&str>,
    default_max: i32,
) -> Result<i32, sqlx::Error> {
    let user_id = user_id.filter(|_| limit.per_user);
    let set: Option<i32> = sqlx::query_scalar(
        r#"SELECT COALESCE(
               (SELECT max_requests FROM rate_limit_overrides
                 WHERE user_id = $1 AND name = $2),
               (SELECT max_requests FROM rate_limit_settings WHERE name = $2))"#,
    )
    .bind(user_id)
    .bind(limit.name)
    .fetch_one(connection)
    .await?;
    Ok(set.unwrap_or(default_max))
}

/// Counts one request by `user_id` against a per-user `limit`, at the count
/// in force for them (using the free code default when no override or global
/// setting applies). The time is the database's, so replicas whose clocks
/// differ agree on where a window starts and ends.
pub async fn take_for_user(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: &str,
) -> Result<Decision, sqlx::Error> {
    take_for_user_with_tier(connection, limit, user_id, DefaultTier::Free).await
}

/// Counts one request by `user_id` against a per-user `limit` using `tier`
/// when neither a per-user override nor a global setting is configured.
pub async fn take_for_user_with_tier(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: &str,
    tier: DefaultTier,
) -> Result<Decision, sqlx::Error> {
    take_for_user_with_default(connection, limit, user_id, limit.default_max_for_tier(tier)).await
}

/// Counts one request by `user_id` against a per-user `limit` using an
/// explicit `default_max` (#7536) when neither a per-user override nor a
/// global setting is configured.
pub async fn take_for_user_with_default(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: &str,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    batch::take_one_for_user(connection, limit, user_id, default_max).await
}

/// Counts one request against a limit with no per-user count, such as the
/// site-wide sign-up limit, under `subject`, at the admin's global count or
/// the default. The time is the database's, as in [`take_for_user`].
pub async fn take(
    connection: &mut PgConnection,
    limit: &Limit,
    subject: &str,
) -> Result<Decision, sqlx::Error> {
    let max = max_in_force(&mut *connection, limit, None).await?;
    let now = database_now(&mut *connection).await?;
    counted(
        limit,
        consume(connection, &limit.key(subject), limit.window_secs, max, now).await,
    )
}

/// The database's current time: `clock_timestamp()`, which advances within a
/// transaction, unlike `now()`.
/// Counts one request against `user_id` at the limit's own count, with no
/// setting or override applied: for a cap no admin may raise.
pub async fn take_fixed_for_user(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: &str,
) -> Result<Decision, sqlx::Error> {
    take_fixed(connection, limit, user_id).await
}

/// Counts one request against `subject`, such as an organization id, at the
/// limit's own count, with no setting or override applied.
pub async fn take_fixed(
    connection: &mut PgConnection,
    limit: &Limit,
    subject: &str,
) -> Result<Decision, sqlx::Error> {
    let now = database_now(&mut *connection).await?;
    counted(
        limit,
        consume(
            connection,
            &limit.key(subject),
            limit.window_secs,
            limit.default_max,
            now,
        )
        .await,
    )
}

/// Exposes each limit's refused and unreadable series at zero before either
/// is counted. A series that first appears at 1 has no earlier sample, so an
/// alert's `increase()` misses a lone first refusal.
pub fn expose_limits(limits: &[&Limit]) {
    for limit in limits {
        crate::metrics::rate_limit_refusals().with_label_values(&[limit.name]);
        crate::metrics::rate_limit_unavailable().with_label_values(&[limit.name]);
    }
}

/// Counts a refusal of `limit` in `codewire_rate_limit_refusals_total`, so an
/// alert sees an account reach a cap, and a limit that couldn't be read, which
/// its caller refuses, in `codewire_rate_limit_unavailable_total` (#3297 item
/// 13).
fn counted(
    limit: &Limit,
    decision: Result<Decision, sqlx::Error>,
) -> Result<Decision, sqlx::Error> {
    let counter = match &decision {
        Ok(decision) if decision.allowed => return Ok(*decision),
        Ok(_) => crate::metrics::rate_limit_refusals(),
        Err(_) => crate::metrics::rate_limit_unavailable(),
    };
    counter.with_label_values(&[limit.name]).inc();
    decision
}

pub(crate) fn from_unix_timestamp_millis(ms: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok()
}

async fn database_now(connection: &mut PgConnection) -> Result<OffsetDateTime, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(connection)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_and_an_unreadable_limit_each_count_once_and_an_admission_not_at_all() {
        // Its own name, so no other test's counting moves these series.
        const COUNTED: Limit = Limit {
            name: "test_counted",
            key_prefix: "test_counted",
            window_secs: 60,
            default_max: 1,
            paid_default_max: None,
            per_user: false,
            per_org: false,
        };
        let refusals = || {
            crate::metrics::rate_limit_refusals()
                .with_label_values(&[COUNTED.name])
                .get()
        };
        let unavailable = || {
            crate::metrics::rate_limit_unavailable()
                .with_label_values(&[COUNTED.name])
                .get()
        };
        let decision = |allowed| Decision {
            allowed,
            count: 1,
            max: 1,
            resets_at: OffsetDateTime::now_utc(),
        };
        let before = (refusals(), unavailable());
        assert!(counted(&COUNTED, Ok(decision(true))).is_ok_and(|d| d.allowed));
        assert_eq!(
            (refusals(), unavailable()),
            before,
            "an admission counts nothing"
        );
        assert!(counted(&COUNTED, Ok(decision(false))).is_ok_and(|d| !d.allowed));
        assert_eq!((refusals(), unavailable()), (before.0 + 1, before.1));
        assert!(counted(&COUNTED, Err(sqlx::Error::PoolClosed)).is_err());
        assert_eq!((refusals(), unavailable()), (before.0 + 1, before.1 + 1));
    }

    fn utc_hms(hour: u8, minute: u8, second: u8) -> OffsetDateTime {
        OffsetDateTime::new_utc(
            time::Date::from_calendar_date(2026, time::Month::November, 13).unwrap(),
            time::Time::from_hms(hour, minute, second).unwrap(),
        )
    }

    #[test]
    fn a_refusal_names_the_limit_and_when_it_resets() {
        let decision = Decision {
            allowed: false,
            count: 11,
            max: 10,
            resets_at: utc_hms(14, 5, 30),
        };
        assert_eq!(
            decision.refusal("sandbox creates", &SANDBOX_CREATE),
            "at most 10 sandbox creates a minute; try again after 14:05:30 UTC"
        );
    }

    #[test]
    fn exposed_limits_report_zero_refused_and_unreadable_before_any() {
        use prometheus::Encoder;

        expose_limits(&[&CARD_SETUP_ORGANIZATION, &CARD_SETUP_USER]);
        let mut rendered = Vec::new();
        prometheus::TextEncoder::new()
            .encode(&prometheus::gather(), &mut rendered)
            .unwrap();
        let rendered = String::from_utf8(rendered).unwrap();
        for name in [CARD_SETUP_ORGANIZATION.name, CARD_SETUP_USER.name] {
            for metric in [
                "codewire_rate_limit_refusals_total",
                "codewire_rate_limit_unavailable_total",
            ] {
                let series = format!("{metric}{{limit=\"{name}\"}} 0\n");
                assert!(rendered.contains(&series), "{series} in {rendered}");
            }
        }
    }

    #[test]
    fn named_limits_keep_their_keys_and_are_unique() {
        assert_eq!(SANDBOX_CREATE.key("u1"), "env_create:u1");
        assert_eq!(SANDBOX_START.key("u1"), "env_start:u1");
        assert_eq!(SNAPSHOT_CREATE.key("u1"), "snapshot_create:u1");
        assert_eq!(SIGNUP.key("all"), "signup:all");
        assert_eq!(SIGNUP_ADDRESS.key("ab12"), "signup_address:ab12");
        assert_eq!(CARD_SETUP_ADDRESS.key("ab12"), "card_setup_address:ab12");
        assert_eq!(SANDBOX_CREATE_HOURLY.key("u1"), "env_create_hourly:u1");
        assert_eq!(ORG_CREATE.key("u1"), "org_create:u1");
        assert_eq!(MAIL_PASSWORD_RESET.key("ab"), "mail_password_reset:ab");
        assert_eq!(MAIL_VERIFICATION.key("ab"), "mail_verification:ab");
        assert_eq!(
            API_KEY_REFUSED_AUDIT.key("ak1:/codewire.v1.EnvironmentService/DeleteEnvironment"),
            "api_key_refused:ak1:/codewire.v1.EnvironmentService/DeleteEnvironment"
        );
        assert_eq!(API_KEY_REFUSED_AUDIT.window_secs, 60);
        assert_eq!(API_KEY_REFUSED_AUDIT.default_max, 1);
        assert!(!LIMITS.contains(&API_KEY_REFUSED_AUDIT));
        let mut names: Vec<_> = LIMITS.iter().map(|limit| limit.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), LIMITS.len());
    }

    #[test]
    fn a_sign_up_refusal_says_an_hour_and_retry_after_counts_down_to_the_reset() {
        let decision = Decision {
            allowed: false,
            count: 101,
            max: 100,
            resets_at: utc_hms(15, 0, 0),
        };
        assert_eq!(
            decision.refusal("sign-ups", &SIGNUP),
            "at most 100 sign-ups an hour; try again after 15:00:00 UTC"
        );
        assert_eq!(decision.retry_after_secs(utc_hms(14, 59, 30)), 30);
        // At or past the reset a client still waits a second, never zero.
        assert_eq!(decision.retry_after_secs(utc_hms(15, 0, 0)), 1);
        assert_eq!(decision.retry_after_secs(utc_hms(15, 10, 0)), 1);
    }

    #[test]
    fn default_max_for_tier_raises_only_sandbox_create_limits_for_paid_orgs() {
        assert_eq!(SANDBOX_CREATE.default_max_for_tier(DefaultTier::Free), 10);
        assert_eq!(SANDBOX_CREATE.default_max_for_tier(DefaultTier::Paid), 120);
        assert_eq!(
            SANDBOX_CREATE_HOURLY.default_max_for_tier(DefaultTier::Free),
            60
        );
        assert_eq!(
            SANDBOX_CREATE_HOURLY.default_max_for_tier(DefaultTier::Paid),
            1_000
        );
        // Non-tiered limits keep their free default across all tiers.
        assert_eq!(SANDBOX_START.default_max_for_tier(DefaultTier::Paid), 10);
        assert_eq!(SNAPSHOT_CREATE.default_max_for_tier(DefaultTier::Paid), 10);
        assert_eq!(ORG_CREATE.default_max_for_tier(DefaultTier::Paid), 5);
    }

    #[test]
    fn configurable_limit_excludes_fixed_security_caps_while_prefix_lookup_resolves_both() {
        for limit in LIMITS {
            assert_eq!(configurable_limit(limit.name), Some(limit));
            assert_eq!(limit_by_key_prefix(limit.key_prefix), Some((limit, true)));
        }
        for fixed in FIXED_LIMITS {
            assert_eq!(
                configurable_limit(fixed.name),
                None,
                "fixed limit {} must not be configurable",
                fixed.name
            );
            assert_eq!(limit_by_key_prefix(fixed.key_prefix), Some((fixed, false)));
        }
        assert_eq!(configurable_limit("unknown_limit"), None);
        assert_eq!(limit_by_key_prefix("unknown_prefix"), None);
    }

    #[test]
    fn ietf_ratelimit_headers_format_policy_remaining_and_retry_after() {
        let allowed = Decision {
            allowed: true,
            count: 3,
            max: 10,
            resets_at: utc_hms(15, 1, 0),
        };
        let mut headers = http::HeaderMap::new();
        allowed.apply_ietf_headers(&mut headers, &SANDBOX_CREATE, utc_hms(15, 0, 15));
        assert_eq!(
            headers[RATELIMIT_POLICY_HEADER],
            "\"sandbox_create\";q=10;w=60"
        );
        assert_eq!(headers[RATELIMIT_HEADER], "\"sandbox_create\";r=7;t=45");
        assert!(!headers.contains_key(http::header::RETRY_AFTER));

        let refused = Decision {
            allowed: false,
            count: 11,
            max: 10,
            resets_at: utc_hms(15, 1, 0),
        };
        let mut refused_headers = http::HeaderMap::new();
        refused.apply_ietf_headers(&mut refused_headers, &SANDBOX_CREATE, utc_hms(15, 0, 40));
        assert_eq!(
            refused_headers[RATELIMIT_POLICY_HEADER],
            "\"sandbox_create\";q=10;w=60"
        );
        assert_eq!(
            refused_headers[RATELIMIT_HEADER],
            "\"sandbox_create\";r=0;t=20"
        );
        assert_eq!(refused_headers[http::header::RETRY_AFTER], "20");
    }
}
