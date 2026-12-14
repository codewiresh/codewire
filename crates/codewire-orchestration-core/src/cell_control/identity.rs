//! mTLS client-certificate to `CellId` identity resolution.
//!
//! EU derives `caller_cell_id` exclusively from the verified client
//! certificate presented on the mTLS handshake. Wildcard DNS SANs, Common
//! Names, and ambiguous multi-cell certificates are rejected fail-closed.

use std::collections::{BTreeMap, BTreeSet};

use codewire_tls::{TlsPeer, VerifiedClient};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer as _, X509Certificate};

use super::{CellControlError, CellId};

/// Maps verified mTLS client certificates to their exact [`CellId`].
#[derive(Clone, Debug)]
pub struct CellIdentityAuthorizer {
    /// Lowercased exact DNS SAN -> owning `CellId`.
    allowed_dns_names: BTreeMap<String, CellId>,
}

impl CellIdentityAuthorizer {
    /// Builds an authorizer from explicit `(dns_name, cell_id)` pairs.
    ///
    /// Rejects empty, wildcard (`*`), or duplicate DNS names.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (String, CellId)>,
    ) -> Result<Self, CellControlError> {
        let mut allowed_dns_names = BTreeMap::new();
        for (raw_dns, cell_id) in entries {
            let normalized = normalize_exact_dns_name(&raw_dns)?;
            if allowed_dns_names
                .insert(normalized.clone(), cell_id)
                .is_some()
            {
                return Err(CellControlError::InvalidArgument(format!(
                    "duplicate cell DNS identity '{normalized}'"
                )));
            }
        }
        Ok(Self { allowed_dns_names })
    }

    /// Builds an authorizer where each configured `cell_id` maps to
    /// `<cell_id>.<dns_suffix>` (for example `us-1.cell.codewire.internal`).
    pub fn from_dns_suffix(
        cell_ids: impl IntoIterator<Item = CellId>,
        dns_suffix: &str,
    ) -> Result<Self, CellControlError> {
        let suffix = normalize_exact_dns_name(dns_suffix)?;
        let mut entries = Vec::new();
        for cell_id in cell_ids {
            let dns_name = format!("{}.{suffix}", cell_id.as_str());
            entries.push((dns_name, cell_id));
        }
        Self::from_entries(entries)
    }

    /// Resolves the authenticated `caller_cell_id` from a `TlsPeer`.
    ///
    /// Returns [`CellControlError::Unauthenticated`] when no verified client
    /// certificate was presented, and [`CellControlError::PermissionDenied`]
    /// when the certificate carries a wildcard DNS SAN, matches no allowed
    /// cell, or ambiguously matches more than one cell.
    pub fn resolve_peer(&self, peer: &TlsPeer) -> Result<CellId, CellControlError> {
        let client = peer
            .client
            .as_ref()
            .ok_or(CellControlError::Unauthenticated)?;
        self.resolve_client(client)
    }

    /// Resolves the authenticated `caller_cell_id` from a [`VerifiedClient`].
    pub fn resolve_client(&self, client: &VerifiedClient) -> Result<CellId, CellControlError> {
        let dns_sans = extract_exact_dns_sans(client.certificate_der())?;
        let mut matched_cells = BTreeSet::new();
        for san in dns_sans {
            if let Some(cell_id) = self.allowed_dns_names.get(&san) {
                matched_cells.insert(cell_id.clone());
            }
        }
        if matched_cells.len() != 1 {
            return Err(CellControlError::PermissionDenied);
        }
        matched_cells
            .into_iter()
            .next()
            .ok_or(CellControlError::PermissionDenied)
    }
}

/// Extracts all Subject Alternative Name DNS entries from a verified leaf DER
/// certificate. Refuses any certificate containing a wildcard DNS SAN (`*`)
/// and never falls back to the Subject Common Name.
fn extract_exact_dns_sans(der: &[u8]) -> Result<Vec<String>, CellControlError> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|_| CellControlError::PermissionDenied)?;
    let san_ext = cert
        .subject_alternative_name()
        .map_err(|_| CellControlError::PermissionDenied)?;
    let Some(san_ext) = san_ext else {
        return Err(CellControlError::PermissionDenied);
    };

    let mut dns_names = Vec::new();
    for name in &san_ext.value.general_names {
        if let GeneralName::DNSName(dns) = name {
            if dns.contains('*') {
                return Err(CellControlError::PermissionDenied);
            }
            let normalized = dns.trim().trim_end_matches('.').to_ascii_lowercase();
            if !normalized.is_empty() {
                dns_names.push(normalized);
            }
        }
    }
    if dns_names.is_empty() {
        return Err(CellControlError::PermissionDenied);
    }
    Ok(dns_names)
}

fn normalize_exact_dns_name(raw: &str) -> Result<String, CellControlError> {
    let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.contains('*')
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(CellControlError::InvalidArgument(
            "cell DNS identity must be a non-wildcard ASCII hostname".to_owned(),
        ));
    }
    Ok(normalized)
}
