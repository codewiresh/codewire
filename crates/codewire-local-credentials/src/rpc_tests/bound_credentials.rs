//! RPC round-trip tests for local host-bound credentials and profile
//! `bound_entries` over the owner-only Unix socket (#5043).

use codewire_access::{BoundCredentialSlot, StoredBoundCredentialBinding, StoredPresentation};

use super::*;

#[test]
fn add_bound_credential_request_debug_redacts_token() {
    let canary = b"cw-synthetic-bound-secret-canary";
    let request = v1::AddBoundCredentialRequest {
        name: "vendor".into(),
        hosts: vec!["api.vendor.example.com".into()],
        presentation: "header".into(),
        headers: vec!["Authorization".into()],
        scheme: Some("Bearer".into()),
        prefix: Some("vt_".into()),
        username: None,
        env_var: Some("VENDOR_TOKEN".into()),
        token: canary.to_vec(),
        expires_at_unix: None,
    };
    let rendered = format!("{request:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(
        !rendered.contains("cw-synthetic-bound-secret-canary"),
        "Debug output leaked token bytes: {rendered}"
    );
}

#[tokio::test]
async fn rpc_add_bound_credential_and_profile_bound_entries_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let config = runtime_config(&temp);
    let store = TestProtectedStore::default();
    let (shutdown, server) = start_listening_authority(
        config.clone(),
        store,
        codewire_access::builtin_provider_catalog(),
        Default::default(),
    )
    .await;
    let mut client = connect_when_ready(&config).await;

    assert!(AuthorityFeature::BoundCredentials.served_by(client.info().protocol_version));

    let header_cred = client
        .add_bound_credential(
            NewBoundCredential {
                display_name: "vendor-api".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["API.Vendor.Example.COM".into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["X-Api-Key".into()],
                        scheme: None,
                    },
                    env_var: Some("VENDOR_API_KEY".into()),
                    prefix: Some("vt_".into()),
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"synthetic-vendor-header-canary").unwrap(),
        )
        .await
        .expect("add header bound credential");
    assert_eq!(header_cred.metadata.provider.as_str(), "bound");
    assert_eq!(
        header_cred.metadata.bound_binding,
        Some(StoredBoundCredentialBinding {
            hosts: vec!["api.vendor.example.com".into()],
            presentation: StoredPresentation::Header {
                headers: vec!["X-Api-Key".into()],
                scheme: None,
            },
            env_var: Some("VENDOR_API_KEY".into()),
            prefix: Some("vt_".into()),
        })
    );

    let basic_cred = client
        .add_bound_credential(
            NewBoundCredential {
                display_name: "vendor-git".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["api.vendor.example.com".into()],
                    presentation: StoredPresentation::Basic {
                        username: "git-bot".into(),
                    },
                    env_var: None,
                    prefix: None,
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"synthetic-vendor-basic-canary").unwrap(),
        )
        .await
        .expect("add basic bound credential");
    assert_eq!(
        basic_cred.metadata.bound_binding,
        Some(StoredBoundCredentialBinding {
            hosts: vec!["api.vendor.example.com".into()],
            presentation: StoredPresentation::Basic {
                username: "git-bot".into(),
            },
            env_var: None,
            prefix: None,
        })
    );

    // List and get preserve bound_binding.
    let listed = client.list_credentials().await.unwrap();
    assert_eq!(listed.len(), 2);
    let fetched = client
        .get_credential(&header_cred.metadata.id)
        .await
        .unwrap();
    assert_eq!(
        fetched.metadata.bound_binding,
        header_cred.metadata.bound_binding
    );

    // Profile create/update/list/get/revisions preserve bound_entries.
    let slot_header = BoundCredentialSlot::new(header_cred.metadata.id.clone());
    let slot_basic = BoundCredentialSlot::new(basic_cred.metadata.id.clone());
    let created = client
        .create_profile_with_bound(
            &AccessProfileName::parse("forge").unwrap(),
            &BTreeMap::new(),
            &BTreeMap::from([(slot_header.clone(), header_cred.metadata.id.clone())]),
        )
        .await
        .expect("create profile with bound entry");
    assert_eq!(created.profile.bound_entries.len(), 1);
    assert_eq!(
        created.profile.bound_entries.get(&slot_header),
        Some(&header_cred.metadata.id)
    );

    let updated = client
        .update_profile_with_bound(
            &created.profile.id,
            created.profile.revision,
            &BTreeMap::new(),
            &BTreeMap::from([
                (slot_header.clone(), header_cred.metadata.id.clone()),
                (slot_basic.clone(), basic_cred.metadata.id.clone()),
            ]),
        )
        .await
        .expect("add paired basic bound credential on same host");
    assert_eq!(updated.profile.revision, 2);
    assert_eq!(updated.profile.bound_entries.len(), 2);

    let revisions = client
        .list_profile_revisions(&created.profile.id)
        .await
        .unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].profile.bound_entries.len(), 1);
    assert_eq!(revisions[1].profile.bound_entries.len(), 2);

    // Invalid reserved provider host fails closed via RPC with InvalidArgument.
    let rejected = client
        .add_bound_credential(
            NewBoundCredential {
                display_name: "anthropic-bad".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["api.anthropic.com".into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["Authorization".into()],
                        scheme: Some("Bearer".into()),
                    },
                    env_var: None,
                    prefix: None,
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"synthetic-canary").unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(rejected.code(), Code::InvalidArgument);
    assert_eq!(
        store_refusal_reason(&rejected),
        Some(StoreRefusal::BoundHostProvider.reason())
    );

    drop(client);
    shutdown.send(()).unwrap();
    server.await.unwrap().unwrap();
}
