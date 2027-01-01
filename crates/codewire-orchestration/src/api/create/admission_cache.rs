//! Bounded, short-TTL in-process L1 caches for non-secret create-path
//! organization admission metadata and presets.
//!
//! Postgres remains the single source of truth. `insert_environment_attempt`
//! always re-locks `organizations`, `org_members`, and quota state atomically
//! inside `TX1`, so a stale L1 entry can never bypass suspension, deletion,
//! quota, or billing enforcement; it only eliminates redundant pre-insert read
//! round-trips on warm creates while letting policy changes propagate within
//! the short TTL window.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::Preset;
use super::rate_limits::CreateOrgAdmissionContext;

/// Short TTL for in-process org admission metadata so billing/plan/feature
/// flag changes propagate quickly while collapsing back-to-back create RTTs.
pub(crate) const ORG_ADMISSION_L1_TTL: Duration = Duration::from_secs(5);
/// Short TTL for in-process preset lookups.
pub(crate) const PRESET_L1_TTL: Duration = Duration::from_secs(10);

const ORG_ADMISSION_L1_MAX_ENTRIES: usize = 2_048;
const ORG_SELECTOR_L1_MAX_ENTRIES: usize = 2_048;
const PRESET_L1_MAX_ENTRIES: usize = 512;

#[derive(Clone)]
struct CachedEntry<T> {
    value: T,
    expires_at: Instant,
}

pub(super) struct OrgAdmissionL1Cache {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<(String, String), CachedEntry<CreateOrgAdmissionContext>>>,
}

impl OrgAdmissionL1Cache {
    pub(super) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn get(&self, org_id: &str, user_id: &str) -> Option<CreateOrgAdmissionContext> {
        self.get_at(org_id, user_id, Instant::now())
    }

    pub(super) fn get_at(
        &self,
        org_id: &str,
        user_id: &str,
        now: Instant,
    ) -> Option<CreateOrgAdmissionContext> {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (org_id.to_owned(), user_id.to_owned());
        match guard.get(&key) {
            Some(entry) if now < entry.expires_at => Some(entry.value.clone()),
            Some(_) => {
                guard.remove(&key);
                None
            }
            None => None,
        }
    }

    pub(super) fn insert(&self, org_id: &str, user_id: &str, value: CreateOrgAdmissionContext) {
        self.insert_at(org_id, user_id, value, Instant::now());
    }

    pub(super) fn insert_at(
        &self,
        org_id: &str,
        user_id: &str,
        value: CreateOrgAdmissionContext,
        now: Instant,
    ) {
        // Never cache inactive/deleting organizations so deletion checks stay fresh.
        if !value.org_active || self.ttl.is_zero() {
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= self.max_entries {
            guard.retain(|_, entry| now < entry.expires_at);
            if guard.len() >= self.max_entries {
                guard.clear();
            }
        }
        guard.insert(
            (org_id.to_owned(), user_id.to_owned()),
            CachedEntry {
                value,
                expires_at: now + self.ttl,
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn invalidate_org(&self, org_id: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|(cached_org, _), _| cached_org != org_id);
    }
}

pub(crate) struct PresetL1Cache {
    ttl: Duration,
    max_entries: usize,
    by_id: Mutex<HashMap<String, CachedEntry<Preset>>>,
    by_slug: Mutex<HashMap<(String, String), CachedEntry<Preset>>>,
}

impl PresetL1Cache {
    pub(crate) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            by_id: Mutex::new(HashMap::new()),
            by_slug: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn get_by_id(&self, preset_id: &str) -> Option<Preset> {
        self.get_by_id_at(preset_id, Instant::now())
    }

    pub(crate) fn get_by_id_at(&self, preset_id: &str, now: Instant) -> Option<Preset> {
        let mut guard = self.by_id.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.get(preset_id) {
            Some(entry) if now < entry.expires_at => Some(entry.value.clone()),
            Some(_) => {
                guard.remove(preset_id);
                None
            }
            None => None,
        }
    }

    pub(crate) fn insert_by_id(&self, preset: Preset) {
        self.insert_by_id_at(preset, Instant::now());
    }

    pub(crate) fn insert_by_id_at(&self, preset: Preset, now: Instant) {
        if self.ttl.is_zero() {
            return;
        }
        let mut guard = self.by_id.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= self.max_entries {
            guard.retain(|_, entry| now < entry.expires_at);
            if guard.len() >= self.max_entries {
                guard.clear();
            }
        }
        let id = preset.id.clone();
        guard.insert(
            id,
            CachedEntry {
                value: preset,
                expires_at: now + self.ttl,
            },
        );
    }

    pub(crate) fn get_by_slug(&self, org_id: &str, slug: &str) -> Option<Preset> {
        self.get_by_slug_at(org_id, slug, Instant::now())
    }

    pub(crate) fn get_by_slug_at(&self, org_id: &str, slug: &str, now: Instant) -> Option<Preset> {
        let mut guard = self.by_slug.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (org_id.to_owned(), slug.to_owned());
        match guard.get(&key) {
            Some(entry) if now < entry.expires_at => Some(entry.value.clone()),
            Some(_) => {
                guard.remove(&key);
                None
            }
            None => None,
        }
    }

    pub(crate) fn insert_by_slug(&self, org_id: &str, slug: &str, preset: Preset) {
        self.insert_by_slug_at(org_id, slug, preset, Instant::now());
    }

    pub(crate) fn insert_by_slug_at(&self, org_id: &str, slug: &str, preset: Preset, now: Instant) {
        if self.ttl.is_zero() {
            return;
        }
        let mut guard = self.by_slug.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= self.max_entries {
            guard.retain(|_, entry| now < entry.expires_at);
            if guard.len() >= self.max_entries {
                guard.clear();
            }
        }
        guard.insert(
            (org_id.to_owned(), slug.to_owned()),
            CachedEntry {
                value: preset,
                expires_at: now + self.ttl,
            },
        );
    }

    pub(crate) fn invalidate_preset(&self, preset_id: &str) {
        {
            let mut guard = self.by_id.lock().unwrap_or_else(PoisonError::into_inner);
            guard.remove(preset_id);
        }
        {
            let mut guard = self.by_slug.lock().unwrap_or_else(PoisonError::into_inner);
            guard.retain(|_, entry| entry.value.id != preset_id);
        }
    }
}

type OrgSelectorKey = (String, Option<String>, String);

/// Bounded, short-TTL L1 cache mapping `(user_id, api_key_org_scope, selector)`
/// to resolved `org_id` for `CreateEnvironment` requests that pass an org slug
/// or empty default selector instead of `org_id`.
pub(crate) struct OrgSelectorL1Cache {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<OrgSelectorKey, CachedEntry<String>>>,
}

impl OrgSelectorL1Cache {
    pub(crate) fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn get(
        &self,
        user_id: &str,
        api_key_org: Option<&str>,
        selector: &str,
    ) -> Option<String> {
        self.get_at(user_id, api_key_org, selector, Instant::now())
    }

    pub(crate) fn get_at(
        &self,
        user_id: &str,
        api_key_org: Option<&str>,
        selector: &str,
        now: Instant,
    ) -> Option<String> {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (
            user_id.to_owned(),
            api_key_org.map(str::to_owned),
            selector.to_owned(),
        );
        match guard.get(&key) {
            Some(entry) if now < entry.expires_at => Some(entry.value.clone()),
            Some(_) => {
                guard.remove(&key);
                None
            }
            None => None,
        }
    }

    pub(crate) fn insert(
        &self,
        user_id: &str,
        api_key_org: Option<&str>,
        selector: &str,
        org_id: String,
    ) {
        self.insert_at(user_id, api_key_org, selector, org_id, Instant::now());
    }

    pub(crate) fn insert_at(
        &self,
        user_id: &str,
        api_key_org: Option<&str>,
        selector: &str,
        org_id: String,
        now: Instant,
    ) {
        if self.ttl.is_zero() || org_id.is_empty() {
            return;
        }
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= self.max_entries {
            guard.retain(|_, entry| now < entry.expires_at);
            if guard.len() >= self.max_entries {
                guard.clear();
            }
        }
        guard.insert(
            (
                user_id.to_owned(),
                api_key_org.map(str::to_owned),
                selector.to_owned(),
            ),
            CachedEntry {
                value: org_id,
                expires_at: now + self.ttl,
            },
        );
    }

    pub(crate) fn invalidate_org(&self, org_id: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, entry| entry.value != org_id);
    }
}

pub(crate) fn invalidate_org_selector_cache(org_id: &str) {
    if let Some(cache) = global_org_selector_l1_cache() {
        cache.invalidate_org(org_id);
    }
}

pub(super) fn global_org_admission_l1_cache() -> Option<&'static OrgAdmissionL1Cache> {
    if cfg!(test) {
        return None;
    }
    static CACHE: OnceLock<OrgAdmissionL1Cache> = OnceLock::new();
    Some(CACHE.get_or_init(|| {
        OrgAdmissionL1Cache::new(ORG_ADMISSION_L1_TTL, ORG_ADMISSION_L1_MAX_ENTRIES)
    }))
}

pub(crate) fn global_org_selector_l1_cache() -> Option<&'static OrgSelectorL1Cache> {
    if cfg!(test) {
        return None;
    }
    static CACHE: OnceLock<OrgSelectorL1Cache> = OnceLock::new();
    Some(
        CACHE.get_or_init(|| {
            OrgSelectorL1Cache::new(ORG_ADMISSION_L1_TTL, ORG_SELECTOR_L1_MAX_ENTRIES)
        }),
    )
}

pub(crate) fn global_preset_l1_cache() -> Option<&'static PresetL1Cache> {
    if cfg!(test) {
        return None;
    }
    static CACHE: OnceLock<PresetL1Cache> = OnceLock::new();
    Some(CACHE.get_or_init(|| PresetL1Cache::new(PRESET_L1_TTL, PRESET_L1_MAX_ENTRIES)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::create::rate_limits::SandboxRatePolicy;

    fn sample_context(org_active: bool) -> CreateOrgAdmissionContext {
        CreateOrgAdmissionContext {
            org_active,
            gvisor_environments_enabled: false,
            nested_kvm_enabled: false,
            rate_limits: SandboxRatePolicy::Unlimited,
            dedicated_cpu_allowed: true,
            quota_row: crate::quota::OrgQuotaRow {
                rate_card: "unlimited".to_owned(),
                max_concurrent_environments: None,
                max_concurrent_sandbox: None,
                max_cpu_millicores: None,
                max_memory_mb: None,
                plan_key: None,
                plan_max_concurrent_sandboxes: None,
                plan_max_vcpu: None,
                plan_max_memory_gib: None,
                default_max_environments: None,
                default_max_sandbox: None,
                default_max_cpu_millicores: None,
                default_max_memory_mb: None,
            },
        }
    }

    #[test]
    fn org_admission_l1_respects_ttl_active_flag_isolation_and_invalidation() {
        let cache = OrgAdmissionL1Cache::new(Duration::from_secs(5), 4);
        let t0 = Instant::now();

        // Inactive orgs are never cached.
        cache.insert_at("org-del", "user-1", sample_context(false), t0);
        assert!(cache.get_at("org-del", "user-1", t0).is_none());

        // Active org hits within TTL, scoped strictly to (org_id, user_id).
        cache.insert_at("org-1", "user-1", sample_context(true), t0);
        assert!(
            cache
                .get_at("org-1", "user-1", t0 + Duration::from_secs(4))
                .is_some()
        );
        assert!(cache.get_at("org-1", "user-2", t0).is_none());
        assert!(cache.get_at("org-2", "user-1", t0).is_none());

        // Expires once TTL elapses.
        assert!(
            cache
                .get_at("org-1", "user-1", t0 + Duration::from_secs(5))
                .is_none()
        );

        // Explicit org invalidation evicts all users for that org only.
        cache.insert_at("org-1", "user-1", sample_context(true), t0);
        cache.insert_at("org-1", "user-2", sample_context(true), t0);
        cache.insert_at("org-2", "user-1", sample_context(true), t0);
        cache.invalidate_org("org-1");
        assert!(cache.get_at("org-1", "user-1", t0).is_none());
        assert!(cache.get_at("org-1", "user-2", t0).is_none());
        assert!(cache.get_at("org-2", "user-1", t0).is_some());
    }

    #[test]
    fn preset_l1_respects_ttl_and_invalidation() {
        let cache = PresetL1Cache::new(Duration::from_secs(10), 4);
        let t0 = Instant::now();
        let preset = Preset {
            id: "preset-1".to_owned(),
            name: "Rust".to_owned(),
            org_id: Some("org-1".to_owned()),
            official: false,
            default_ttl_seconds: Some(3600),
            project_spec: Default::default(),
            sandbox_template_config: None,
        };
        cache.insert_by_id_at(preset.clone(), t0);
        cache.insert_by_slug_at("org-1", "rust", preset, t0);

        assert_eq!(
            cache
                .get_by_id_at("preset-1", t0 + Duration::from_secs(9))
                .unwrap()
                .name,
            "Rust"
        );
        assert_eq!(
            cache
                .get_by_slug_at("org-1", "rust", t0 + Duration::from_secs(9))
                .unwrap()
                .id,
            "preset-1"
        );
        assert!(
            cache
                .get_by_id_at("preset-1", t0 + Duration::from_secs(10))
                .is_none()
        );
        assert!(
            cache
                .get_by_slug_at("org-1", "rust", t0 + Duration::from_secs(10))
                .is_none()
        );

        let preset = Preset {
            id: "preset-2".to_owned(),
            name: "Go".to_owned(),
            org_id: Some("org-1".to_owned()),
            official: false,
            default_ttl_seconds: None,
            project_spec: Default::default(),
            sandbox_template_config: None,
        };
        cache.insert_by_id_at(preset.clone(), t0);
        cache.insert_by_slug_at("org-1", "go", preset, t0);
        cache.invalidate_preset("preset-2");
        assert!(cache.get_by_id_at("preset-2", t0).is_none());
        assert!(cache.get_by_slug_at("org-1", "go", t0).is_none());
    }

    #[test]
    fn org_selector_l1_respects_ttl_tenant_api_key_scope_and_invalidation() {
        let cache = OrgSelectorL1Cache::new(Duration::from_secs(5), 4);
        let t0 = Instant::now();

        // Empty resolved org IDs are never cached.
        cache.insert_at("user-1", None, "acme", String::new(), t0);
        assert!(cache.get_at("user-1", None, "acme", t0).is_none());

        // Scoped strictly to (user_id, api_key_org, selector).
        cache.insert_at("user-1", None, "acme", "org-1".to_owned(), t0);
        cache.insert_at("user-1", Some("org-2"), "", "org-2".to_owned(), t0);
        assert_eq!(
            cache.get_at("user-1", None, "acme", t0 + Duration::from_secs(4)),
            Some("org-1".to_owned())
        );
        assert!(cache.get_at("user-2", None, "acme", t0).is_none());
        assert!(cache.get_at("user-1", Some("org-2"), "acme", t0).is_none());
        assert_eq!(
            cache.get_at("user-1", Some("org-2"), "", t0),
            Some("org-2".to_owned())
        );
        assert!(cache.get_at("user-1", None, "", t0).is_none());

        // Expires once TTL elapses.
        assert!(
            cache
                .get_at("user-1", None, "acme", t0 + Duration::from_secs(5))
                .is_none()
        );

        // Explicit org invalidation evicts only entries resolving to that org.
        cache.insert_at("user-1", None, "acme", "org-1".to_owned(), t0);
        cache.insert_at("user-2", None, "beta", "org-2".to_owned(), t0);
        cache.invalidate_org("org-1");
        assert!(cache.get_at("user-1", None, "acme", t0).is_none());
        assert_eq!(
            cache.get_at("user-2", None, "beta", t0),
            Some("org-2".to_owned())
        );
    }
}
