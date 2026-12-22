//! Unified OIDC exchange (`POST /v1/auth/oidc/exchange`) handling both
//! Codewire Sandbox OIDC tokens (cloud + local VMs) and external CI OIDC
//! tokens (Forgejo Actions, GitHub Actions, GitLab CI).

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

use crate::jwks::{JwksProvider, JwtAlg};
use crate::policy::{CachedPolicyStore, OidcRule};
use crate::scope::{
    is_protected_scope, resolve_write_scope_template, validate_opt_in_cache_scope, validate_scope,
};
use crate::token::{CacheTokenClaims, DEFAULT_TOKEN_TTL_SECS, MAX_TOKEN_TTL_SECS, SigningKeyRing};

const CLOCK_SKEW_SECS: i64 = 60;
const SANDBOX_WRITER_GROUP_SUFFIX: &str = ":cache-writers";

#[derive(Debug, Deserialize)]
pub struct ExchangeRequest {
    pub org_id: String,
    pub jwt: String,
    #[serde(default)]
    pub write_scope: Option<String>,
    #[serde(default)]
    pub read_scopes: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct ExchangeResponse {
    pub token: String,
    pub expires_at: i64,
    pub write_scope: Option<String>,
    pub read_scopes: Vec<String>,
    pub protocols: Vec<String>,
}

#[derive(Debug, Error)]
pub enum ExchangeError {
    #[error("invalid jwt: {0}")]
    InvalidJwt(&'static str),
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
    #[error("internal error: {0}")]
    Internal(String),
}

struct ParsedJwt<'a> {
    alg: JwtAlg,
    kid: Option<String>,
    signing_input: &'a str,
    signature: Vec<u8>,
    claims: Value,
    issuer: String,
}

fn parse_unverified_jwt(jwt: &str) -> Result<ParsedJwt<'_>, ExchangeError> {
    let mut parts = jwt.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ExchangeError::InvalidJwt("malformed jwt"));
    };

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ExchangeError::InvalidJwt("invalid header encoding"))?;
    let header_val: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| ExchangeError::InvalidJwt("invalid header json"))?;
    let obj = header_val
        .as_object()
        .ok_or(ExchangeError::InvalidJwt("header must be a json object"))?;

    // Reject header key-injection parameters outright.
    for forbidden in ["jku", "x5u", "jwk", "x5c"] {
        if obj.contains_key(forbidden) {
            return Err(ExchangeError::InvalidJwt(
                "header key injection parameter forbidden",
            ));
        }
    }

    let alg_str = obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(ExchangeError::InvalidJwt("missing alg"))?;
    let alg = match alg_str {
        "RS256" => JwtAlg::Rs256,
        "ES256" => JwtAlg::Es256,
        "EdDSA" => JwtAlg::EdDsa,
        _ => return Err(ExchangeError::InvalidJwt("unsupported jwt alg")),
    };
    let kid = obj.get("kid").and_then(Value::as_str).map(str::to_owned);

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ExchangeError::InvalidJwt("invalid payload encoding"))?;
    let claims: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ExchangeError::InvalidJwt("invalid payload json"))?;
    let issuer = claims
        .get("iss")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ExchangeError::InvalidJwt("missing iss claim"))?
        .trim_end_matches('/')
        .to_owned();

    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ExchangeError::InvalidJwt("invalid signature encoding"))?;
    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = &jwt[..signing_input_len];

    Ok(ParsedJwt {
        alg,
        kid,
        signing_input,
        signature,
        claims,
        issuer,
    })
}

fn validate_standard_claims(
    claims: &Value,
    expected_aud: &str,
    now: OffsetDateTime,
) -> Result<(), ExchangeError> {
    let aud_matches = match claims.get("aud") {
        Some(Value::String(s)) => s == expected_aud,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected_aud)),
        _ => false,
    };
    if !aud_matches {
        return Err(ExchangeError::Forbidden(
            "token audience does not match target organization",
        ));
    }

    let now_ts = now.unix_timestamp();
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(ExchangeError::InvalidJwt("missing exp claim"))?;
    if now_ts > exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(ExchangeError::InvalidJwt("jwt expired"));
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64)
        && now_ts < nbf.saturating_sub(CLOCK_SKEW_SECS)
    {
        return Err(ExchangeError::InvalidJwt("jwt not yet valid"));
    }
    Ok(())
}

fn claim_as_string(claims: &Value, key: &str) -> Option<String> {
    match claims.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn rule_matches(rule: &OidcRule, claims: &Value) -> bool {
    for (key, expected) in &rule.match_claims {
        let Some(actual) = claim_as_string(claims, key) else {
            return false;
        };
        if actual != *expected {
            return false;
        }
    }
    true
}

fn apply_narrowing(
    granted_write: Option<String>,
    granted_reads: Vec<String>,
    req_write: Option<String>,
    req_reads: Option<Vec<String>>,
) -> Result<(Option<String>, Vec<String>), ExchangeError> {
    let write_scope = match req_write {
        None => granted_write,
        Some(requested) if requested.trim().is_empty() => None,
        Some(requested) => {
            if granted_write.as_deref() == Some(requested.as_str()) {
                Some(requested)
            } else {
                return Err(ExchangeError::Forbidden(
                    "requested write_scope is not granted by matched policy",
                ));
            }
        }
    };

    let read_scopes = match req_reads {
        None => granted_reads,
        Some(requested) => {
            let allowed: HashSet<&str> = granted_reads.iter().map(String::as_str).collect();
            for scope in &requested {
                if !allowed.contains(scope.as_str()) {
                    return Err(ExchangeError::Forbidden(
                        "requested read_scope is not granted by matched policy",
                    ));
                }
            }
            requested
        }
    };

    Ok((write_scope, read_scopes))
}

pub struct ExchangeDeps<'a> {
    pub cache_origin: &'a str,
    pub identity_issuer_base: Option<&'a str>,
    pub policy: &'a CachedPolicyStore,
    pub jwks: &'a dyn JwksProvider,
    pub signer: &'a SigningKeyRing,
}

struct MatchedGrant {
    write_scope: Option<String>,
    read_scopes: Vec<String>,
    protocols: Vec<String>,
    ttl_secs: i64,
    rule_id: String,
}

pub async fn exchange_oidc_token(
    deps: &ExchangeDeps<'_>,
    req: ExchangeRequest,
    now: OffsetDateTime,
) -> Result<ExchangeResponse, ExchangeError> {
    let org_id = req.org_id.trim();
    if org_id.is_empty() {
        return Err(ExchangeError::Forbidden("missing org_id"));
    }

    let org_state = deps
        .policy
        .org_state_cached(org_id)
        .await
        .map_err(|e| ExchangeError::Internal(e.to_string()))?;
    let Some(org_state) = org_state.filter(|s| s.enabled) else {
        return Err(ExchangeError::Forbidden(
            "cache is not enabled for this organization",
        ));
    };

    let parsed = parse_unverified_jwt(&req.jwt)?;
    let expected_aud = format!("{}/orgs/{org_id}", deps.cache_origin.trim_end_matches('/'));

    // Check audience/time bounds and ensure the issuer is configured for this
    // organization BEFORE any outbound JWKS fetch or cache insertion (prevents
    // unauthenticated SSRF and JWKS cache memory DoS via arbitrary `iss`).
    validate_standard_claims(&parsed.claims, &expected_aud, now)?;

    let sandbox_issuer = deps
        .identity_issuer_base
        .map(|base| format!("{}/orgs/{org_id}", base.trim_end_matches('/')));
    let is_sandbox_issuer = sandbox_issuer.as_deref() == Some(parsed.issuer.as_str());
    let configured_rules = if is_sandbox_issuer {
        Vec::new()
    } else {
        let rules = deps
            .policy
            .oidc_rules(org_id, &parsed.issuer)
            .await
            .map_err(|e| ExchangeError::Internal(e.to_string()))?;
        if rules.is_empty() {
            return Err(ExchangeError::Forbidden(
                "issuer is not configured for this organization",
            ));
        }
        rules
    };

    let jwk = deps
        .jwks
        .resolve_key(&parsed.issuer, parsed.kid.as_deref())
        .await
        .map_err(|_| ExchangeError::InvalidJwt("could not resolve signing key"))?;
    if !jwk.verify(
        parsed.alg,
        parsed.signing_input.as_bytes(),
        &parsed.signature,
    ) {
        return Err(ExchangeError::InvalidJwt(
            "jwt signature verification failed",
        ));
    }

    let grant = if is_sandbox_issuer {
        evaluate_sandbox_claims(org_id, &parsed.claims)?
    } else {
        evaluate_external_ci_claims(configured_rules, &parsed.claims)?
    };

    let (write_scope, read_scopes) = apply_narrowing(
        grant.write_scope,
        grant.read_scopes,
        req.write_scope,
        req.read_scopes,
    )?;

    let iat = now.unix_timestamp();
    let exp = iat + grant.ttl_secs.clamp(60, MAX_TOKEN_TTL_SECS);
    let claims = CacheTokenClaims {
        org_id: org_id.to_owned(),
        policy_version: org_state.policy_version,
        write_scope: write_scope.clone(),
        read_scopes: read_scopes.clone(),
        protocols: grant.protocols.clone(),
        rule_id: grant.rule_id,
        iat,
        exp,
    };
    let token = deps
        .signer
        .mint(&claims)
        .map_err(|e| ExchangeError::Internal(e.to_string()))?;

    Ok(ExchangeResponse {
        token,
        expires_at: exp,
        write_scope,
        read_scopes,
        protocols: grant.protocols,
    })
}

fn evaluate_sandbox_claims(org_id: &str, claims: &Value) -> Result<MatchedGrant, ExchangeError> {
    // Sandbox OIDC tokens nest org_id, sandbox_id, placement, and owner_user_id
    // under the top-level `codewire.sh` claim object (`docs/dev/SANDBOX-IDENTITY.md`).
    let cw =
        claims
            .get("codewire.sh")
            .and_then(Value::as_object)
            .ok_or(ExchangeError::Forbidden(
                "missing codewire.sh claims object on sandbox token",
            ))?;

    let token_org = cw.get("org_id").and_then(Value::as_str).unwrap_or_default();
    if token_org != org_id {
        return Err(ExchangeError::Forbidden("sandbox token org_id mismatch"));
    }

    let placement = cw
        .get("placement")
        .and_then(Value::as_str)
        .unwrap_or("cloud");

    let protocols = vec![
        "webdav".to_owned(),
        "cas".to_owned(),
        "turbo".to_owned(),
        "gha".to_owned(),
    ];

    if placement == "local" {
        let owner_user_id = cw
            .get("owner_user_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(ExchangeError::Forbidden(
                "missing owner_user_id on local sandbox token",
            ))?;
        let write_scope = format!("user/{}", owner_user_id.to_ascii_lowercase());
        validate_scope(&write_scope)
            .map_err(|_| ExchangeError::Forbidden("invalid derived local user scope"))?;
        return Ok(MatchedGrant {
            write_scope: Some(write_scope.clone()),
            read_scopes: vec![write_scope, "main".to_owned()],
            protocols,
            ttl_secs: DEFAULT_TOKEN_TTL_SECS,
            rule_id: "builtin:sandbox-local".to_owned(),
        });
    }

    let sandbox_id = cw
        .get("sandbox_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ExchangeError::Forbidden(
            "missing sandbox_id on cloud sandbox token",
        ))?;
    let writer_group = format!("{org_id}{SANDBOX_WRITER_GROUP_SUFFIX}");
    let is_main_writer = claims
        .get("groups")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|g| g.as_str() == Some(writer_group.as_str()))
        });

    if is_main_writer {
        return Ok(MatchedGrant {
            write_scope: Some("main".to_owned()),
            read_scopes: vec!["main".to_owned()],
            protocols,
            ttl_secs: DEFAULT_TOKEN_TTL_SECS,
            rule_id: "builtin:sandbox-writer".to_owned(),
        });
    }

    let write_scope = match cw.get("cache_scope") {
        None | Some(Value::Null) => format!("sandbox/{}", sandbox_id.to_ascii_lowercase()),
        Some(Value::String(requested)) => {
            validate_opt_in_cache_scope(requested).map_err(|_| {
                ExchangeError::Forbidden("invalid cache_scope claim on sandbox token")
            })?;
            if requested == "user" {
                let owner_user_id = cw
                    .get("owner_user_id")
                    .or_else(|| cw.get("created_by"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(ExchangeError::Forbidden(
                        "missing owner_user_id on cloud sandbox token for user cache_scope",
                    ))?;
                format!("user/{}", owner_user_id.to_ascii_lowercase())
            } else {
                requested.clone()
            }
        }
        Some(_) => {
            return Err(ExchangeError::Forbidden(
                "invalid cache_scope claim type on sandbox token",
            ));
        }
    };
    validate_scope(&write_scope)
        .map_err(|_| ExchangeError::Forbidden("invalid derived cloud sandbox scope"))?;
    if is_protected_scope(&write_scope) {
        return Err(ExchangeError::Forbidden(
            "cloud sandbox cache_scope cannot target protected scope",
        ));
    }
    Ok(MatchedGrant {
        write_scope: Some(write_scope.clone()),
        read_scopes: vec![write_scope, "main".to_owned()],
        protocols,
        ttl_secs: DEFAULT_TOKEN_TTL_SECS,
        rule_id: "builtin:sandbox-cloud".to_owned(),
    })
}

fn evaluate_external_ci_claims(
    rules: Vec<OidcRule>,
    claims: &Value,
) -> Result<MatchedGrant, ExchangeError> {
    let matched = rules
        .into_iter()
        .find(|rule| rule_matches(rule, claims))
        .ok_or(ExchangeError::Forbidden("no matching cache OIDC rule"))?;

    let git_ref = claims.get("ref").and_then(Value::as_str);
    let write_scope = match matched.write_scope_template.as_deref() {
        None | Some("") => None,
        Some(template) => {
            let resolved = resolve_write_scope_template(template, git_ref)
                .map_err(|_| ExchangeError::Forbidden("could not resolve write_scope_template"))?;
            // Defense-in-depth: never allow pull_request_target to write a protected scope.
            if is_protected_scope(&resolved)
                && claim_as_string(claims, "event_name").as_deref() == Some("pull_request_target")
            {
                return Err(ExchangeError::Forbidden(
                    "pull_request_target is forbidden on protected scopes",
                ));
            }
            Some(resolved)
        }
    };

    let mut read_scopes = Vec::new();
    if let Some(ref ws) = write_scope {
        read_scopes.push(ws.clone());
    }
    for scope in matched.read_scopes {
        if !read_scopes.contains(&scope) {
            read_scopes.push(scope);
        }
    }

    Ok(MatchedGrant {
        write_scope,
        read_scopes,
        protocols: matched.allowed_protocols,
        ttl_secs: i64::from(matched.max_ttl_secs),
        rule_id: matched.id,
    })
}
