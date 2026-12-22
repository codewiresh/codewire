//! HTTP service for the in-TEE SEV-SNP Trustee custody daemon.
//!
//! Exposes two strict listener surfaces:
//! 1. **External / Tailnet-only API** (authenticated by short-lived scoped
//!    Ed25519 JWTs for orchestration, or RA-TLS SEV-SNP attestation for peers):
//!    - `GET /v1/health` — non-secret readiness and measurement status
//!    - `POST /v1/keys/generate` — in-TEE 32-byte DEK generation + AEAD wrapping
//!      (returns ONLY public metadata + ciphertext; never raw DEK)
//!    - `POST /v1/peer/challenge` — single-use 32-byte challenge nonce
//!    - `POST /v1/peer/join` — same-version RA-TLS peer join (`M_v1 <-> M_v1`)
//!    - `POST /v1/peer/upgrade-handoff` — signed M-of-N upgrade handoff
//!      (`M_v1 -> M_v2`)
//! 2. **Loopback-only internal KBS release API** (`127.0.0.1`, never exposed
//!    outside the Trustee SEV-SNP VM):
//!    - `POST /internal/v1/keys/unwrap` — unwraps a `WrappedDekEnvelope` inside
//!      TEE RAM for KBS JWE release to an attested confidential guest.

use std::sync::{Arc, RwLock};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::auth::{AuthScope, ScopedJwtVerifier};
use crate::peer_sync::{
    PeerChallenge, PeerChallengeStore, PeerJoinRequest, PeerTmwkTransfer, SnpVcekVerifier,
    UpgradeHandoffRequest, UpgradeTrustPolicy, authorize_same_version_peer_join,
    authorize_signed_upgrade_handoff,
};
use crate::tmwk::{GeneratedDekResult, Tmwk, WrappedDekEnvelope};

/// Shared in-TEE custody state. `TMWK` lives strictly in SEV-SNP RAM.
pub struct CustodyState {
    pub local_measurement_hex: String,
    pub tmwk: RwLock<Option<Tmwk>>,
    pub jwt_verifier: Arc<ScopedJwtVerifier>,
    pub challenges: PeerChallengeStore,
    pub vcek_verifier: Arc<dyn SnpVcekVerifier>,
    pub upgrade_policy: UpgradeTrustPolicy,
}

impl CustodyState {
    pub fn new(
        local_measurement_hex: String,
        initial_tmwk: Option<Tmwk>,
        jwt_verifier: Arc<ScopedJwtVerifier>,
        vcek_verifier: Arc<dyn SnpVcekVerifier>,
        upgrade_policy: UpgradeTrustPolicy,
    ) -> Self {
        Self {
            local_measurement_hex,
            tmwk: RwLock::new(initial_tmwk),
            jwt_verifier,
            challenges: PeerChallengeStore::default(),
            vcek_verifier,
            upgrade_policy,
        }
    }

    pub fn install_tmwk(&self, tmwk: Tmwk) {
        let mut guard = self
            .tmwk
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(tmwk);
    }

    fn current_tmwk(&self) -> Result<Tmwk, StatusCode> {
        let guard = self
            .tmwk
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub measurement_hex: String,
    pub tmwk_loaded: bool,
    pub tmwk_generation: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateDekRequest {
    pub environment_id: String,
    #[serde(default = "default_key_version")]
    pub key_version: u32,
}

fn default_key_version() -> u32 {
    1
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnwrapDekRequest {
    pub wrapped_dek: WrappedDekEnvelope,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnwrapDekResponse {
    pub key_b64: String,
    pub key_sha256: String,
}

/// Builds the external (Tailnet/mTLS) Trustee custody router.
///
/// Deliberately does NOT include `/internal/v1/keys/unwrap`.
pub fn external_router(state: Arc<CustodyState>) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/keys/generate", post(generate_dek))
        .route("/v1/peer/challenge", post(issue_peer_challenge))
        .route("/v1/peer/join", post(peer_join))
        .route("/v1/peer/upgrade-handoff", post(peer_upgrade_handoff))
        .with_state(state)
}

/// Builds the loopback-only (`127.0.0.1`) router consumed strictly by the
/// co-located KBS process inside the same SEV-SNP VM.
pub fn loopback_internal_router(state: Arc<CustodyState>) -> Router {
    Router::new()
        .route("/internal/v1/keys/unwrap", post(internal_unwrap_dek))
        .with_state(state)
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str, StatusCode> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    raw.strip_prefix("Bearer ").ok_or(StatusCode::UNAUTHORIZED)
}

async fn health(State(state): State<Arc<CustodyState>>) -> Json<HealthResponse> {
    let guard = state
        .tmwk
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Json(HealthResponse {
        measurement_hex: state.local_measurement_hex.clone(),
        tmwk_loaded: guard.is_some(),
        tmwk_generation: guard.as_ref().map(Tmwk::generation),
    })
}

async fn generate_dek(
    State(state): State<Arc<CustodyState>>,
    headers: HeaderMap,
    Json(req): Json<GenerateDekRequest>,
) -> Result<Json<GeneratedDekResult>, StatusCode> {
    let token = extract_bearer(&headers)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    state
        .jwt_verifier
        .verify(token, AuthScope::DekGenerate, now)
        .map_err(|err| match err {
            crate::auth::AuthError::ReplayCacheFull => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::UNAUTHORIZED,
        })?;

    let tmwk = state.current_tmwk()?;
    let generated = tmwk
        .generate_and_wrap_dek(&req.environment_id, req.key_version)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Json(generated))
}

async fn internal_unwrap_dek(
    State(state): State<Arc<CustodyState>>,
    Json(req): Json<UnwrapDekRequest>,
) -> Result<Json<UnwrapDekResponse>, StatusCode> {
    let tmwk = state.current_tmwk()?;
    let dek = tmwk
        .unwrap_dek(&req.wrapped_dek)
        .map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(Json(UnwrapDekResponse {
        key_b64: STANDARD.encode(dek.as_slice()),
        key_sha256: req.wrapped_dek.key_sha256,
    }))
}

async fn issue_peer_challenge(State(state): State<Arc<CustodyState>>) -> Json<PeerChallenge> {
    Json(state.challenges.issue())
}

async fn peer_join(
    State(state): State<Arc<CustodyState>>,
    Json(req): Json<PeerJoinRequest>,
) -> Result<Json<PeerTmwkTransfer>, StatusCode> {
    let nonce = state
        .challenges
        .consume(&req.challenge_id)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let tmwk = state.current_tmwk()?;
    let transfer = authorize_same_version_peer_join(
        &state.local_measurement_hex,
        &tmwk,
        &req,
        &nonce,
        state.vcek_verifier.as_ref(),
    )
    .map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(Json(transfer))
}

async fn peer_upgrade_handoff(
    State(state): State<Arc<CustodyState>>,
    Json(req): Json<UpgradeHandoffRequest>,
) -> Result<Json<PeerTmwkTransfer>, StatusCode> {
    let nonce = state
        .challenges
        .consume(&req.join.challenge_id)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let tmwk = state.current_tmwk()?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let transfer = authorize_signed_upgrade_handoff(
        &state.local_measurement_hex,
        &tmwk,
        &req,
        &nonce,
        state.vcek_verifier.as_ref(),
        &state.upgrade_policy,
        now,
    )
    .map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(Json(transfer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use codewire_vmm_guest_probe::confidential::sev_guest::{SNP_REPORT_LEN, SnpAttestationReport};
    use http_body_util::BodyExt as _;
    use std::collections::BTreeMap;
    use tower::ServiceExt as _;

    use crate::auth::{DEFAULT_TOKEN_TTL_SECS, ScopedJwtSigner};
    use crate::peer_sync::PeerSyncError;

    struct DummyVcek;
    impl SnpVcekVerifier for DummyVcek {
        fn verify_vcek_signature(
            &self,
            _raw_report: &[u8; SNP_REPORT_LEN],
            _parsed: &SnpAttestationReport,
        ) -> Result<(), PeerSyncError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn external_router_generates_wrapped_dek_and_never_exposes_unwrap() {
        let signer = ScopedJwtSigner::new(
            [0x11; 32],
            "CodewireOrchestration",
            "codewire-orchestration",
            "KBS",
            DEFAULT_TOKEN_TTL_SECS,
        )
        .unwrap();
        let verifier = Arc::new(
            ScopedJwtVerifier::new(signer.verifying_key_bytes(), "CodewireOrchestration", "KBS")
                .unwrap(),
        );
        let state = Arc::new(CustodyState::new(
            "a".repeat(96),
            Some(Tmwk::generate(1)),
            verifier,
            Arc::new(DummyVcek),
            UpgradeTrustPolicy {
                maintainer_pubkeys: BTreeMap::new(),
                threshold: 0,
            },
        ));
        let ext = external_router(state.clone());

        // 1. Generate DEK with valid short-lived scoped JWT.
        let token = signer
            .mint(
                AuthScope::DekGenerate,
                time::OffsetDateTime::now_utc().unix_timestamp(),
            )
            .unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/keys/generate")
            .header("authorization", format!("Bearer {}", token.as_str()))
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"environmentId":"550e8400-e29b-41d4-a716-446655440000"}"#,
            ))
            .unwrap();
        let resp = ext.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let generated: GeneratedDekResult = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            generated.key_uri,
            "kbs:///default/codewire-workspace-luks/550e8400-e29b-41d4-a716-446655440000"
        );

        // 2. External router must NOT serve /internal/v1/keys/unwrap (404).
        let unwrap_req = Request::builder()
            .method("POST")
            .uri("/internal/v1/keys/unwrap")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&UnwrapDekRequest {
                    wrapped_dek: generated.wrapped_dek.clone(),
                })
                .unwrap(),
            ))
            .unwrap();
        let unwrap_resp = ext.oneshot(unwrap_req).await.unwrap();
        assert_eq!(unwrap_resp.status(), StatusCode::NOT_FOUND);

        // 3. Loopback router unwraps the DEK inside TEE RAM.
        let loopback = loopback_internal_router(state);
        let unwrap_req2 = Request::builder()
            .method("POST")
            .uri("/internal/v1/keys/unwrap")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&UnwrapDekRequest {
                    wrapped_dek: generated.wrapped_dek,
                })
                .unwrap(),
            ))
            .unwrap();
        let unwrap_resp2 = loopback.oneshot(unwrap_req2).await.unwrap();
        assert_eq!(unwrap_resp2.status(), StatusCode::OK);
        let unwrapped_bytes = unwrap_resp2.into_body().collect().await.unwrap().to_bytes();
        let unwrapped: UnwrapDekResponse = serde_json::from_slice(&unwrapped_bytes).unwrap();
        assert_eq!(unwrapped.key_sha256, generated.key_sha256);
        assert_eq!(STANDARD.decode(&unwrapped.key_b64).unwrap().len(), 32);
    }
}
