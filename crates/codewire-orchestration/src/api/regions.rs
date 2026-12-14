//! Configured execution regions and cell placement mapping (#7668, #7671).
//!
//! Each configured region maps to its primary execution cell (`cell_id`) and
//! regional HTTPS preview base domain (`preview_base_domain`, for example
//! `cwpreview.sh` in EU and `us.cwpreview.sh` in US).

use axum::http::StatusCode;
use codewire_server_core::error::AppResult;
use serde::Deserialize;

use crate::errors::{coded, coded_owned};

pub const DEFAULT_REGION: &str = "eu";
pub const DEFAULT_CELL_ID: &str = "eu-1";
pub const DEFAULT_EU_LABEL: &str = "Europe (Frankfurt)";
pub const DEFAULT_US_LABEL: &str = "US East (Newark)";
pub const DEFAULT_US_CELL_ID: &str = "us-1";

/// One configured execution region and its cell routing metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionConfig {
    pub id: String,
    pub label: String,
    pub cell_id: String,
    pub preview_base_domain: String,
}

/// Public view returned by `GetEnvironmentCreateOptions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionOptionView {
    pub id: String,
    pub label: String,
    pub preview_base_domain: String,
    pub is_default: bool,
}

#[derive(Debug, Deserialize)]
struct RegionConfigJson {
    id: String,
    label: String,
    cell_id: String,
    #[serde(default)]
    preview_base_domain: String,
    #[serde(default)]
    is_default: bool,
}

/// Process-wide immutable registry of configured execution regions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionRegistry {
    default_region: String,
    regions: Vec<RegionConfig>,
}

impl RegionRegistry {
    /// Single-region EU default used when `CODEWIRE_REGIONS_JSON` is unset.
    pub fn default_single(preview_base_domain: &str) -> Self {
        let cell_id = std::env::var("CODEWIRE_CELL_ID")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| is_valid_identifier(value, 64))
            .unwrap_or_else(|| DEFAULT_CELL_ID.to_owned());
        Self {
            default_region: DEFAULT_REGION.to_owned(),
            regions: vec![RegionConfig {
                id: DEFAULT_REGION.to_owned(),
                label: DEFAULT_EU_LABEL.to_owned(),
                cell_id,
                preview_base_domain: normalize_domain(preview_base_domain),
            }],
        }
    }

    /// Dual-region EU + US registry (handy for tests and multi-region setups).
    pub fn with_eu_and_us(eu_preview_base_domain: &str, us_preview_base_domain: &str) -> Self {
        Self {
            default_region: DEFAULT_REGION.to_owned(),
            regions: vec![
                RegionConfig {
                    id: DEFAULT_REGION.to_owned(),
                    label: DEFAULT_EU_LABEL.to_owned(),
                    cell_id: DEFAULT_CELL_ID.to_owned(),
                    preview_base_domain: normalize_domain(eu_preview_base_domain),
                },
                RegionConfig {
                    id: "us".to_owned(),
                    label: DEFAULT_US_LABEL.to_owned(),
                    cell_id: DEFAULT_US_CELL_ID.to_owned(),
                    preview_base_domain: normalize_domain(us_preview_base_domain),
                },
            ],
        }
    }

    /// Loads regions from `CODEWIRE_REGIONS_JSON`, falling back to EU-only when
    /// unset or blank.
    pub fn from_env(default_preview_base_domain: &str) -> anyhow::Result<Self> {
        let raw = match std::env::var("CODEWIRE_REGIONS_JSON") {
            Ok(value) if !value.trim().is_empty() => value,
            _ => return Ok(Self::default_single(default_preview_base_domain)),
        };
        Self::from_json(&raw, default_preview_base_domain)
    }

    /// Parses and validates a JSON array of configured regions.
    pub fn from_json(raw: &str, default_preview_base_domain: &str) -> anyhow::Result<Self> {
        let entries: Vec<RegionConfigJson> = serde_json::from_str(raw)
            .map_err(|error| anyhow::anyhow!("invalid CODEWIRE_REGIONS_JSON: {error}"))?;
        if entries.is_empty() {
            anyhow::bail!("CODEWIRE_REGIONS_JSON must declare at least one region");
        }
        let mut regions = Vec::with_capacity(entries.len());
        let mut default_region: Option<String> = None;
        for entry in entries {
            let id = entry.id.trim().to_owned();
            let cell_id = entry.cell_id.trim().to_owned();
            let label = entry.label.trim().to_owned();
            anyhow::ensure!(
                is_valid_identifier(&id, 32),
                "invalid region id '{id}' in CODEWIRE_REGIONS_JSON"
            );
            anyhow::ensure!(
                is_valid_identifier(&cell_id, 64),
                "invalid cell_id '{cell_id}' for region '{id}' in CODEWIRE_REGIONS_JSON"
            );
            anyhow::ensure!(
                !label.is_empty(),
                "label is required for region '{id}' in CODEWIRE_REGIONS_JSON"
            );
            anyhow::ensure!(
                !regions
                    .iter()
                    .any(|existing: &RegionConfig| existing.id == id),
                "duplicate region id '{id}' in CODEWIRE_REGIONS_JSON"
            );
            if entry.is_default {
                anyhow::ensure!(
                    default_region.is_none(),
                    "multiple default regions declared in CODEWIRE_REGIONS_JSON"
                );
                default_region = Some(id.clone());
            }
            let preview_base_domain = if entry.preview_base_domain.trim().is_empty() {
                normalize_domain(default_preview_base_domain)
            } else {
                normalize_domain(&entry.preview_base_domain)
            };
            regions.push(RegionConfig {
                id,
                label,
                cell_id,
                preview_base_domain,
            });
        }
        let default_region = default_region
            .or_else(|| {
                regions
                    .iter()
                    .find(|region| region.id == DEFAULT_REGION)
                    .map(|region| region.id.clone())
            })
            .unwrap_or_else(|| regions[0].id.clone());
        Ok(Self {
            default_region,
            regions,
        })
    }

    /// Returns the default region entry.
    pub fn default_entry(&self) -> &RegionConfig {
        self.regions
            .iter()
            .find(|region| region.id == self.default_region)
            .unwrap_or(&self.regions[0])
    }

    /// Resolves an optional region request against the configured regions.
    pub fn resolve(&self, requested: Option<&str>) -> AppResult<&RegionConfig> {
        let Some(raw) = requested.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(self.default_entry());
        };
        if let Some(found) = self.regions.iter().find(|region| region.id == raw) {
            return Ok(found);
        }
        let available = self
            .regions
            .iter()
            .map(|region| region.id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Err(coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_region",
            format!("unknown or unavailable region '{raw}'; configured regions: {available}"),
        ))
    }

    /// Resolves create placement, rejecting combinations of `host` and `region`.
    pub fn resolve_placement(
        &self,
        requested_region: Option<&str>,
        placement_host: Option<&str>,
    ) -> AppResult<&RegionConfig> {
        let has_region = requested_region
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
        let has_host = placement_host
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
        if has_region && has_host {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_placement",
                "cannot specify both region and host placement",
            ));
        }
        self.resolve(requested_region)
    }

    /// Returns the regional preview base domain for `(region, cell_id)`, falling
    /// back to `fallback` when the cell/region has no explicit override.
    pub fn preview_base_domain_for<'a>(
        &'a self,
        region: &str,
        cell_id: &str,
        fallback: &'a str,
    ) -> &'a str {
        if let Some(entry) = self
            .regions
            .iter()
            .find(|entry| entry.cell_id == cell_id && !entry.preview_base_domain.is_empty())
        {
            return entry.preview_base_domain.as_str();
        }
        if let Some(entry) = self
            .regions
            .iter()
            .find(|entry| entry.id == region && !entry.preview_base_domain.is_empty())
        {
            return entry.preview_base_domain.as_str();
        }
        fallback
    }

    /// Public create-options list for the Dashboard and CLI.
    pub fn options(&self) -> Vec<RegionOptionView> {
        self.regions
            .iter()
            .map(|region| RegionOptionView {
                id: region.id.clone(),
                label: region.label.clone(),
                preview_base_domain: region.preview_base_domain.clone(),
                is_default: region.id == self.default_region,
            })
            .collect()
    }
}

/// Validates an optional region filter for `ListEnvironments`.
pub fn validate_region_filter(raw: &str) -> AppResult<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !is_valid_identifier(trimmed, 32) {
        return Err(coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_region",
            format!("invalid region filter '{trimmed}'"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Validates that a requested region (if any) matches a source snapshot or
/// environment's immutable region; fails closed with 400 on cross-region
/// requests.
pub fn enforce_same_region(
    requested_region: Option<&str>,
    source_region: &str,
    source_kind: &str,
) -> AppResult<()> {
    let Some(requested) = requested_region
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(());
    };
    if requested != source_region {
        return Err(coded_owned(
            StatusCode::BAD_REQUEST,
            "cross_region_not_supported",
            format!(
                "cannot create in region '{requested}' from a {source_kind} in region '{source_region}'; snapshots and forks stay within their region"
            ),
        ));
    }
    Ok(())
}

fn is_valid_identifier(value: &str, max_len: usize) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_single_uses_eu() {
        let registry = RegionRegistry::default_single("cwpreview.sh");
        let entry = registry.resolve(None).unwrap();
        assert_eq!(entry.id, "eu");
        assert_eq!(entry.preview_base_domain, "cwpreview.sh");
        assert!(registry.resolve(Some("us")).is_err());
    }

    #[test]
    fn dual_region_resolves_eu_us_and_preview_domains() {
        let registry = RegionRegistry::with_eu_and_us("cwpreview.sh", "us.cwpreview.sh");
        assert_eq!(registry.resolve(None).unwrap().id, "eu");
        assert_eq!(registry.resolve(Some("eu")).unwrap().cell_id, "eu-1");
        assert_eq!(registry.resolve(Some("us")).unwrap().cell_id, "us-1");
        assert_eq!(
            registry.preview_base_domain_for("eu", "eu-1", "fallback.test"),
            "cwpreview.sh"
        );
        assert_eq!(
            registry.preview_base_domain_for("us", "us-1", "fallback.test"),
            "us.cwpreview.sh"
        );
        assert!(registry.resolve(Some("ap")).is_err());
        assert!(registry.resolve(Some("US")).is_err());
    }

    #[test]
    fn placement_rejects_region_with_host() {
        let registry = RegionRegistry::with_eu_and_us("cwpreview.sh", "us.cwpreview.sh");
        let err = registry
            .resolve_placement(Some("us"), Some("host-1"))
            .unwrap_err();
        assert!(matches!(
            err,
            codewire_server_core::AppError::Coded {
                status: StatusCode::BAD_REQUEST,
                code: "invalid_placement",
                ..
            }
        ));
    }

    #[test]
    fn enforce_same_region_rejects_cross_region_and_allows_absent_or_matching() {
        assert!(enforce_same_region(None, "eu", "snapshot").is_ok());
        assert!(enforce_same_region(Some(""), "eu", "snapshot").is_ok());
        assert!(enforce_same_region(Some("eu"), "eu", "snapshot").is_ok());
        let err = enforce_same_region(Some("us"), "eu", "snapshot").unwrap_err();
        assert!(matches!(
            err,
            codewire_server_core::AppError::Coded {
                status: StatusCode::BAD_REQUEST,
                code: "cross_region_not_supported",
                ..
            }
        ));
    }

    #[test]
    fn from_json_parses_and_validates() {
        let raw = r#"[
            {"id":"eu","label":"Europe (Frankfurt)","cell_id":"eu-1","preview_base_domain":"cwpreview.sh","is_default":true},
            {"id":"us","label":"US East (Newark)","cell_id":"us-1","preview_base_domain":"us.cwpreview.sh"}
        ]"#;
        let registry = RegionRegistry::from_json(raw, "fallback.test").unwrap();
        assert_eq!(registry.options().len(), 2);
        assert!(registry.options()[0].is_default);
        assert!(!registry.options()[1].is_default);
        assert_eq!(registry.resolve(Some("us")).unwrap().cell_id, "us-1");
    }
}
