use super::*;
use crate::migration::EpochAuthority;

fn sample_params(now: i64, scope: CapabilityScope) -> CapabilityIssueParams {
    CapabilityIssueParams {
        org_id: "org-alpha".into(),
        environment_id: "env-123".into(),
        vm_id: "sandbox-env-123".into(),
        node_id: "metal-node-1".into(),
        scope,
        aud: CapabilityAudience::MetalWorkerDataPlane,
        migration_epoch: 2,
        now_unix_secs: now,
        ttl_secs: 45,
        single_use: false,
    }
}

#[test]
fn mint_and_verify_round_trip_all_scopes() {
    let authority = CapabilityAuthority::from_seed([0x11; 32]);
    let verifier = authority.verifier();
    let now = 1_800_000_000;

    for (scope, allowed_target, denied_target) in [
        (CapabilityScope::Exec, "exec", "ssh"),
        (CapabilityScope::Shell, "daemon", "exec"),
        (CapabilityScope::Files, "daemon", "ssh"),
        (CapabilityScope::Ssh, "ssh", "daemon"),
    ] {
        let minted = authority
            .mint(sample_params(now, scope))
            .expect("mint token");
        assert!(is_capability_token(minted.token()));

        let claims = verifier
            .verify_for_tunnel(
                minted.token(),
                &CapabilityExpectation {
                    audience: CapabilityAudience::MetalWorkerDataPlane,
                    node_id: "metal-node-1",
                    vm_id: "sandbox-env-123",
                    tunnel_target: allowed_target,
                    now_unix_secs: now + 10,
                },
            )
            .expect("valid token must verify locally");
        assert_eq!(claims.org_id, "org-alpha");
        assert_eq!(claims.environment_id, "env-123");
        assert_eq!(claims.vm_id, "sandbox-env-123");
        assert_eq!(claims.node_id, "metal-node-1");
        assert_eq!(claims.scope, scope);
        assert_eq!(claims.migration_epoch, 2);

        let err = verifier
            .verify_for_tunnel(
                minted.token(),
                &CapabilityExpectation {
                    audience: CapabilityAudience::MetalWorkerDataPlane,
                    node_id: "metal-node-1",
                    vm_id: "sandbox-env-123",
                    tunnel_target: denied_target,
                    now_unix_secs: now + 10,
                },
            )
            .expect_err("wrong tunnel target must fail closed");
        assert_eq!(err, CapabilityVerifyError::ScopeDenied);
    }
}

#[test]
fn tampered_payload_and_signature_fail_closed() {
    let authority = CapabilityAuthority::from_seed([0x22; 32]);
    let verifier = authority.verifier();
    let now = 1_800_000_000;
    let minted = authority
        .mint(sample_params(now, CapabilityScope::Exec))
        .expect("mint");

    let parts: Vec<&str> = minted.token().split('.').collect();
    assert_eq!(parts.len(), 4);

    // Tamper 1 byte in signature.
    let mut sig = URL_SAFE_NO_PAD
        .decode(parts[3].as_bytes())
        .expect("decode sig");
    sig[0] ^= 0x01;
    let tampered_sig = format!(
        "{}.{}.{}.{}",
        parts[0],
        parts[1],
        parts[2],
        URL_SAFE_NO_PAD.encode(&sig)
    );
    assert_eq!(
        verifier.verify_raw(&tampered_sig, now),
        Err(CapabilityVerifyError::InvalidSignature)
    );

    // Tamper org_id inside payload while keeping original signature.
    let mut claims: CapabilityClaims = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(parts[2].as_bytes())
            .expect("decode payload"),
    )
    .expect("parse claims");
    claims.org_id = "org-beta".into();
    let tampered_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("encode"));
    let tampered_token = format!(
        "{}.{}.{}.{}",
        parts[0], parts[1], tampered_payload, parts[3]
    );
    assert_eq!(
        verifier.verify_raw(&tampered_token, now),
        Err(CapabilityVerifyError::InvalidSignature)
    );
}

#[test]
fn expiry_clock_skew_and_ttl_bounds_fail_closed() {
    let authority = CapabilityAuthority::from_seed([0x33; 32]);
    let verifier = authority.verifier();
    let now = 1_800_000_000;

    // Minting >60s TTL is refused.
    let mut over_ttl = sample_params(now, CapabilityScope::Exec);
    over_ttl.ttl_secs = MAX_CAPABILITY_TTL_SECS + 1;
    assert!(authority.mint(over_ttl).is_err());

    let minted = authority
        .mint(sample_params(now, CapabilityScope::Exec))
        .expect("mint 45s token");

    // Within 5s forward skew: allowed.
    assert!(verifier.verify_raw(minted.token(), now - 5).is_ok());

    // Beyond 5s forward skew (node clock 6s behind issuer): rejected fail-closed.
    assert_eq!(
        verifier.verify_raw(minted.token(), now - 6),
        Err(CapabilityVerifyError::ClockSkewExceeded {
            claim_ts: now,
            now: now - 6,
            max_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        })
    );

    // Exact expiry boundary `now == exp` fails closed (hard deadline, no skew extension).
    assert_eq!(
        verifier.verify_raw(minted.token(), now + 45),
        Err(CapabilityVerifyError::Expired {
            exp: now + 45,
            now: now + 45,
        })
    );

    // Hand-forged token signed with valid key but TTL > 60s MUST still fail verification.
    let mut forged_claims = minted.claims.clone();
    forged_claims.exp = forged_claims.iat + 120;
    let payload_bytes = serde_json::to_vec(&forged_claims).expect("encode");
    let sig = authority
        .signing_key
        .sign(&signing_transcript(&payload_bytes));
    let forged_token = format!(
        "{CAPABILITY_TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload_bytes),
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    );
    assert_eq!(
        verifier.verify_raw(&forged_token, now + 1),
        Err(CapabilityVerifyError::TtlExceedsMaximum {
            ttl_secs: 120,
            max_secs: MAX_CAPABILITY_TTL_SECS,
        })
    );
}

#[test]
fn cross_node_cross_vm_and_key_rotation_checks() {
    let key_old = CapabilityAuthority::from_seed([0x44; 32]);
    let key_new = CapabilityAuthority::from_seed([0x55; 32]);
    let key_untrusted = CapabilityAuthority::from_seed([0x66; 32]);

    let csv = format!(
        "{},{}",
        key_old.verifying_key_hex(),
        key_new.verifying_key_hex()
    );
    let rotating_verifier =
        CapabilityVerifier::from_public_keys_csv(&csv).expect("parse multi-key verifier");
    assert_eq!(rotating_verifier.key_ids().len(), 2);

    let now = 1_800_000_000;
    let tok_old = key_old
        .mint(sample_params(now, CapabilityScope::Exec))
        .expect("mint old");
    let tok_new = key_new
        .mint(sample_params(now, CapabilityScope::Exec))
        .expect("mint new");
    let tok_bad = key_untrusted
        .mint(sample_params(now, CapabilityScope::Exec))
        .expect("mint untrusted");

    assert!(rotating_verifier.verify_raw(tok_old.token(), now).is_ok());
    assert!(rotating_verifier.verify_raw(tok_new.token(), now).is_ok());
    assert_eq!(
        rotating_verifier.verify_raw(tok_bad.token(), now),
        Err(CapabilityVerifyError::UnknownKeyId)
    );

    // Cross-node rejection.
    assert_eq!(
        rotating_verifier.verify_for_tunnel(
            tok_new.token(),
            &CapabilityExpectation {
                audience: CapabilityAudience::MetalWorkerDataPlane,
                node_id: "metal-node-2",
                vm_id: "sandbox-env-123",
                tunnel_target: "exec",
                now_unix_secs: now,
            }
        ),
        Err(CapabilityVerifyError::NodeMismatch)
    );

    // Cross-VM rejection.
    assert_eq!(
        rotating_verifier.verify_for_tunnel(
            tok_new.token(),
            &CapabilityExpectation {
                audience: CapabilityAudience::MetalWorkerDataPlane,
                node_id: "metal-node-1",
                vm_id: "sandbox-env-999",
                tunnel_target: "exec",
                now_unix_secs: now,
            }
        ),
        Err(CapabilityVerifyError::VmMismatch)
    );
}

#[test]
fn domain_separation_from_epoch_authority_and_debug_redaction() {
    let epoch_auth = EpochAuthority::from_seed([0x77; 32]);
    let cap_auth = epoch_auth.to_capability_authority();
    let cap_verifier = epoch_auth.verifier().to_capability_verifier();

    let now = 1_800_000_000;
    let minted = cap_auth
        .mint(sample_params(now, CapabilityScope::Ssh))
        .expect("mint via epoch-derived capability authority");
    assert!(cap_verifier.verify_raw(minted.token(), now).is_ok());

    // Debug output must never leak the raw signed token or signing key.
    let debug_token = format!("{minted:?}");
    assert!(debug_token.contains("[REDACTED]"));
    assert!(!debug_token.contains(minted.token()));
    let debug_auth = format!("{cap_auth:?}");
    assert!(debug_auth.contains("[REDACTED]"));
}

#[test]
fn replay_cache_rejects_duplicate_jti_and_fails_closed_when_full() {
    let cache = CapabilityReplayCache::new(2);
    let now = 1_800_000_000;

    cache
        .check_and_record("jti-1", now + 30, now)
        .expect("first use succeeds");
    assert_eq!(
        cache.check_and_record("jti-1", now + 30, now + 1),
        Err(CapabilityVerifyError::ReplayedToken)
    );
    cache
        .check_and_record("jti-2", now + 30, now + 1)
        .expect("second unique jti succeeds");
    // Cache is now full with 2 unexpired entries -> must fail closed, never evict live entries.
    assert_eq!(
        cache.check_and_record("jti-3", now + 30, now + 2),
        Err(CapabilityVerifyError::ReplayCacheFull)
    );
    // Once entries expire, sweeping reclaims capacity cleanly.
    cache
        .check_and_record("jti-3", now + 60, now + 31)
        .expect("swept after expiry");
}

#[test]
fn oversized_and_unknown_field_tokens_fail_closed() {
    let authority = CapabilityAuthority::from_seed([0x88; 32]);
    let verifier = authority.verifier();
    let now = 1_800_000_000;

    let oversized = format!(
        "{CAPABILITY_TOKEN_PREFIX}{}.sig",
        "a".repeat(MAX_CAPABILITY_TOKEN_BYTES)
    );
    assert!(matches!(
        verifier.verify_raw(&oversized, now),
        Err(CapabilityVerifyError::MalformedToken(_))
    ));

    // Signed JSON containing an unknown field must be rejected by deny_unknown_fields.
    let bad_json = br#"{"v":1,"kid":"deadbeef","jti":"abc","aud":"cw-metal-worker.data-plane.v1","org_id":"o","environment_id":"e","vm_id":"sandbox-1","node_id":"n","scope":"exec","migration_epoch":1,"iat":100,"nbf":100,"exp":120,"extra":"evil"}"#;
    let sig = authority.signing_key.sign(&signing_transcript(bad_json));
    let tok = format!(
        "{CAPABILITY_TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(bad_json),
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    );
    assert!(matches!(
        verifier.verify_raw(&tok, 105),
        Err(CapabilityVerifyError::MalformedToken(_))
    ));
}
