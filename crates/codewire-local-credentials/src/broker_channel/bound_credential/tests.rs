//! Local broker lease-channel tests for generic host-bound (`header` and
//! `basic`) credentials (#5043): grant derivation, projection vs withheld
//! retention across rollover (#7251), in-place rotation, live revocation,
//! profile unset, and zero-canary debug redaction.

use std::collections::BTreeMap;
use std::sync::Arc;

use codewire_access::{
    AccessProfileName, BoundCredentialSlot, EnvironmentAccessBinding, EnvironmentId,
    StoredBoundCredentialBinding, StoredPresentation, builtin_provider_catalog,
};
use codewire_protected_store::{
    EphemeralProtectedStore, ProtectedEntryId, ProtectedStore, ProtectedStoreError,
    ProtectedStorePersistence, ProtectedValue,
};
use uuid::Uuid;

use super::*;
use crate::bound_credential::NewBoundCredential;

#[derive(Clone, Default)]
struct SharedStore(Arc<EphemeralProtectedStore>);

impl ProtectedStore for SharedStore {
    fn persistence(&self) -> ProtectedStorePersistence {
        self.0.persistence()
    }

    fn get(&self, id: &ProtectedEntryId) -> Result<Option<ProtectedValue>, ProtectedStoreError> {
        self.0.get(id)
    }

    fn put(
        &self,
        id: &ProtectedEntryId,
        value: &ProtectedValue,
    ) -> Result<(), ProtectedStoreError> {
        self.0.put(id, value)
    }

    fn delete(&self, id: &ProtectedEntryId) -> Result<(), ProtectedStoreError> {
        self.0.delete(id)
    }
}

const HEADER_CANARY_V1: &[u8] = b"syn-local-header-canary-v1";
const HEADER_CANARY_V2: &[u8] = b"syn-local-header-canary-v2";
const BASIC_CANARY: &[u8] = b"syn-local-basic-canary-v1";
const SECOND_CANARY: &[u8] = b"syn-local-second-canary-v1";

struct BoundChannelFixture {
    _temp: tempfile::TempDir,
    store: SharedStore,
    authority: Arc<LocalCredentialAuthority<SharedStore>>,
    environment_id: EnvironmentId,
    binding: EnvironmentAccessBinding,
    header_id: CredentialId,
    basic_id: CredentialId,
    second_id: CredentialId,
}

impl BoundChannelFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let store = SharedStore::default();
        let authority = Arc::new(
            LocalCredentialAuthority::open(
                &temp.path().join("authority"),
                store.clone(),
                builtin_provider_catalog(),
            )
            .unwrap(),
        );
        let header = authority
            .add_bound_credential(
                NewBoundCredential {
                    display_name: "forge-api".into(),
                    binding: StoredBoundCredentialBinding {
                        hosts: vec!["forge.vendor.com".into()],
                        presentation: StoredPresentation::Header {
                            headers: vec!["Authorization".into()],
                            scheme: Some("Bearer".into()),
                        },
                        env_var: Some("FORGE_API_TOKEN".into()),
                        prefix: Some("vt_".into()),
                    },
                    expires_at_unix: None,
                },
                ProtectedValue::from_slice(HEADER_CANARY_V1).unwrap(),
            )
            .unwrap();
        let basic = authority
            .add_bound_credential(
                NewBoundCredential {
                    display_name: "forge-git".into(),
                    binding: StoredBoundCredentialBinding {
                        hosts: vec!["forge.vendor.com".into()],
                        presentation: StoredPresentation::Basic {
                            username: "walk-git-bot".into(),
                        },
                        env_var: None,
                        prefix: None,
                    },
                    expires_at_unix: None,
                },
                ProtectedValue::from_slice(BASIC_CANARY).unwrap(),
            )
            .unwrap();
        let second = authority
            .add_bound_credential(
                NewBoundCredential {
                    display_name: "second-api".into(),
                    binding: StoredBoundCredentialBinding {
                        hosts: vec!["second.vendor.com".into()],
                        presentation: StoredPresentation::Header {
                            headers: vec!["X-Api-Key".into()],
                            scheme: None,
                        },
                        env_var: Some("SECOND_API_TOKEN".into()),
                        prefix: None,
                    },
                    expires_at_unix: None,
                },
                ProtectedValue::from_slice(SECOND_CANARY).unwrap(),
            )
            .unwrap();
        let profile = authority
            .create_profile_with_bound(
                AccessProfileName::parse("bound-only").unwrap(),
                BTreeMap::new(),
                BTreeMap::from([
                    (
                        BoundCredentialSlot::new(header.metadata.id.clone()),
                        header.metadata.id.clone(),
                    ),
                    (
                        BoundCredentialSlot::new(basic.metadata.id.clone()),
                        basic.metadata.id.clone(),
                    ),
                    (
                        BoundCredentialSlot::new(second.metadata.id.clone()),
                        second.metadata.id.clone(),
                    ),
                ]),
            )
            .unwrap();
        let environment_id = EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap();
        let binding = authority
            .create_environment_access_binding(EnvironmentAccessBinding {
                environment_id: environment_id.clone(),
                profile_id: profile.profile.id,
                profile_revision: profile.profile.revision,
            })
            .unwrap()
            .binding;
        Self {
            _temp: temp,
            store,
            authority,
            environment_id,
            binding,
            header_id: header.metadata.id,
            basic_id: basic.metadata.id,
            second_id: second.metadata.id,
        }
    }

    async fn connect_channel(
        &self,
        binding: EnvironmentAccessBinding,
        generation: u64,
    ) -> (
        LocalCredentialBrokerLeaseClient<SharedStore>,
        tokio::task::JoinHandle<Result<(), BrokerLeaseChannelError>>,
    ) {
        let (server_stream, client_stream) = tokio::net::UnixStream::pair().unwrap();
        let authority = Arc::clone(&self.authority);
        let environment_id = self.environment_id.clone();
        let server = tokio::spawn(serve_broker_lease_channel(
            authority,
            server_stream,
            environment_id,
            generation,
            Some(binding),
        ));
        let client = LocalCredentialBrokerLeaseClient::connect(
            client_stream,
            self.store.clone(),
            self.environment_id.clone(),
            generation,
        )
        .await
        .unwrap();
        (client, server)
    }
}

#[tokio::test]
async fn local_bound_credential_grants_projection_rotation_revocation_and_unset() {
    let fixture = BoundChannelFixture::new();

    // Boot hosts are canonical, sorted, and deduplicated across the same-host forge pair.
    let boot_hosts = fixture
        .authority
        .boot_bound_credential_hosts(&fixture.environment_id, 1, &fixture.binding)
        .unwrap();
    assert_eq!(boot_hosts, vec!["forge.vendor.com", "second.vendor.com"]);

    let (client, server) = fixture.connect_channel(fixture.binding.clone(), 1).await;

    let grants = client.bound_credential_grants().expect("grants loaded");
    assert_eq!(grants.len(), 3);
    let header_grant = grants
        .iter()
        .find(|g| g.credential_id == fixture.header_id)
        .unwrap();
    assert!(header_grant.placeholder.as_str().starts_with("vt_cwp1_"));
    let basic_grant = grants
        .iter()
        .find(|g| g.credential_id == fixture.basic_id)
        .unwrap();
    assert!(basic_grant.placeholder.as_str().starts_with("cwp1_"));

    // All three active grants are projected into CredentialBridgeOpen without raw values.
    let bridge = client.bridge_bound_credentials();
    assert_eq!(bridge.len(), 3);
    let bridge_debug = format!("{bridge:?}");
    for canary in [HEADER_CANARY_V1, BASIC_CANARY, SECOND_CANARY] {
        assert!(!bridge_debug.contains(std::str::from_utf8(canary).unwrap()));
    }
    assert!(bridge.iter().any(|entry| {
        entry.presentation == "header"
            && entry.hosts == vec!["forge.vendor.com"]
            && entry.env_var.as_deref() == Some("FORGE_API_TOKEN")
            && entry.prefix.as_deref() == Some("vt_")
            && entry.username.is_none()
            && entry.placeholder == header_grant.placeholder.as_str()
    }));
    assert!(bridge.iter().any(|entry| {
        entry.presentation == "basic"
            && entry.hosts == vec!["forge.vendor.com"]
            && entry.username.as_deref() == Some("walk-git-bot")
            && entry.env_var.is_none()
            && entry.placeholder == basic_grant.placeholder.as_str()
    }));

    // Live lease resolves exact material from the protected store and refuses unbound hosts.
    let leased = client
        .lease_bound_credential_value(&fixture.header_id, "forge.vendor.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(leased.as_slice(), HEADER_CANARY_V1);
    assert_eq!(
        client
            .lease_bound_credential_value(&fixture.header_id, "second.vendor.com")
            .await
            .unwrap()
            .unwrap_err(),
        BoundCredentialLeaseRefusal::NotBoundToHost
    );

    // In-place rotation takes effect immediately on the next lease without reconnecting.
    let current = fixture
        .authority
        .get_credential(&fixture.header_id)
        .unwrap();
    fixture
        .authority
        .rotate_credential_material(
            &fixture.header_id,
            current.metadata.revocation_generation,
            ProtectedValue::from_slice(HEADER_CANARY_V2).unwrap(),
            None,
            None,
        )
        .unwrap();
    let rotated = client
        .lease_bound_credential_value(&fixture.header_id, "forge.vendor.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated.as_slice(), HEADER_CANARY_V2);

    // Live revocation immediately refuses swaps on the running broker channel.
    fixture
        .authority
        .revoke_credential(&fixture.header_id)
        .unwrap();
    assert_eq!(
        client
            .lease_bound_credential_value(&fixture.header_id, "forge.vendor.com")
            .await
            .unwrap()
            .unwrap_err(),
        BoundCredentialLeaseRefusal::Revoked
    );

    // Basic credential on the same host stays active while header is revoked.
    let basic_leased = client
        .lease_bound_credential_value(&fixture.basic_id, "forge.vendor.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(basic_leased.as_slice(), BASIC_CANARY);

    drop(client);
    server.await.unwrap().unwrap();

    // Across a broker rollover after revoking BOTH credentials on forge.vendor.com (#7251):
    // - boot hosts still include forge.vendor.com so interception stays active;
    // - epoch grants still recognize both revoked placeholders;
    // - CredentialBridgeOpen omits revoked entries and projects only active `second`.
    fixture
        .authority
        .revoke_credential(&fixture.basic_id)
        .unwrap();
    let post_revoke_hosts = fixture
        .authority
        .boot_bound_credential_hosts(&fixture.environment_id, 1, &fixture.binding)
        .unwrap();
    assert_eq!(
        post_revoke_hosts,
        vec!["forge.vendor.com", "second.vendor.com"]
    );

    let (client2, server2) = fixture.connect_channel(fixture.binding.clone(), 1).await;
    let grants2 = client2.bound_credential_grants().expect("grants loaded");
    assert_eq!(grants2.len(), 3);
    let bridge2 = client2.bridge_bound_credentials();
    assert_eq!(bridge2.len(), 1);
    assert_eq!(bridge2[0].hosts, vec!["second.vendor.com"]);
    assert_eq!(
        client2
            .lease_bound_credential_value(&fixture.basic_id, "forge.vendor.com")
            .await
            .unwrap()
            .unwrap_err(),
        BoundCredentialLeaseRefusal::Revoked
    );
    drop(client2);
    server2.await.unwrap().unwrap();

    // Unsetting `second` advances the profile revision; a channel on the new
    // revision refuses `second` with NotSelected.
    let updated = fixture
        .authority
        .update_profile_with_bound(
            &fixture.binding.profile_id,
            fixture.binding.profile_revision,
            BTreeMap::new(),
            BTreeMap::from([
                (
                    BoundCredentialSlot::new(fixture.header_id.clone()),
                    fixture.header_id.clone(),
                ),
                (
                    BoundCredentialSlot::new(fixture.basic_id.clone()),
                    fixture.basic_id.clone(),
                ),
            ]),
        )
        .unwrap();
    let updated_binding = EnvironmentAccessBinding {
        profile_revision: updated.profile.revision,
        ..fixture.binding.clone()
    };
    let (client3, server3) = fixture.connect_channel(updated_binding, 1).await;
    assert_eq!(client3.bound_credential_grants().unwrap().len(), 2);
    assert!(client3.bridge_bound_credentials().is_empty());
    assert_eq!(
        client3
            .lease_bound_credential_value(&fixture.second_id, "second.vendor.com")
            .await
            .unwrap()
            .unwrap_err(),
        BoundCredentialLeaseRefusal::NotSelected
    );
    drop(client3);
    server3.await.unwrap().unwrap();
}

#[test]
fn bound_credential_grant_proto_redacts_placeholder_in_debug() {
    let grant = v1::BoundCredentialGrant {
        credential_id: "cred-1".into(),
        binding: None,
        placeholder: "vt_cwp1_secret_placeholder_canary".into(),
        projected: true,
    };
    let debug = format!("{grant:?}");
    assert!(debug.contains("[REDACTED]"), "{debug}");
    assert!(!debug.contains("secret_placeholder_canary"), "{debug}");
}
