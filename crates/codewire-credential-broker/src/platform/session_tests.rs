use super::*;
use codewire_access::{AccessProfileId, CredentialId, EnvironmentId, GrantProfile, OwnerId};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sqlx::{PgPool, postgres::PgPoolOptions};

use super::tests::support::SyntheticKek;

fn owner_local(profile_selected: bool) -> PlatformRuntimeSession {
    let context = GrantContext {
        environment_id: EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap(),
        environment_generation: 7,
        placement: GrantPlacement::PlatformToLocal,
        user_id: OwnerId::parse("synthetic-owner").unwrap(),
        organization_id: Some(OwnerId::parse("synthetic-org").unwrap()),
        allow_personal_credentials: profile_selected,
        authorized_credentials: if profile_selected {
            [CredentialId::parse(Uuid::new_v4().to_string()).unwrap()].into()
        } else {
            Default::default()
        },
    };
    let profile = profile_selected.then(|| EnvironmentAccessBinding {
        environment_id: context.environment_id.clone(),
        profile_id: AccessProfileId::parse(Uuid::new_v4().to_string()).unwrap(),
        profile_revision: 3,
    });
    PlatformRuntimeSession::owner_local(
        context.clone(),
        Owner::User(context.user_id),
        profile,
        [7; 32],
        unix_now().unwrap() + 60,
    )
    .unwrap()
}

#[test]
fn owner_local_profile_and_projection_only_are_distinct_closed_bindings() {
    for selected in [false, true] {
        let session = owner_local(selected);
        assert!(session.validate().is_ok());
        let RuntimeIdentity::OwnerLocal { profile, .. } = &session.identity else {
            panic!("owner-local session acquired a Pod identity");
        };
        assert_eq!(profile.is_some(), selected);
        assert_eq!(
            session.context.placement.credential_storage(),
            Placement::Platform
        );
        assert_eq!(
            session.context.placement.execution_target(),
            Placement::Local
        );
        let mut invalid = session.clone();
        invalid.context.placement = GrantPlacement::Platform;
        assert_eq!(invalid.validate(), Err(PlatformRuntimeError::Denied));
        invalid.context.placement = GrantPlacement::Local;
        assert_eq!(invalid.validate(), Err(PlatformRuntimeError::Denied));
    }
}

#[test]
fn owner_local_session_rejects_unbound_or_invalid_runtime_selection() {
    for attack in [
        "zero generation",
        "huge generation",
        "noncanonical environment",
        "nil environment",
        "missing org",
        "wrong owner",
        "expired",
        "wrong profile environment",
        "zero revision",
        "huge revision",
        "noncanonical profile",
        "empty hash",
        "missing profile",
    ] {
        let mut invalid = owner_local(true);
        match attack {
            "zero generation" => invalid.context.environment_generation = 0,
            "huge generation" => invalid.context.environment_generation = u64::MAX,
            "noncanonical environment" => {
                invalid.context.environment_id = EnvironmentId::parse("host-label").unwrap()
            }
            "nil environment" => {
                invalid.context.environment_id =
                    EnvironmentId::parse(Uuid::nil().to_string()).unwrap()
            }
            "missing org" => invalid.context.organization_id = None,
            "wrong owner" => {
                invalid.credential_owner = Owner::User(OwnerId::parse("another-owner").unwrap())
            }
            "expired" => invalid.identity_expires_at_unix = unix_now().unwrap(),
            _ => {
                let RuntimeIdentity::OwnerLocal {
                    profile,
                    selection_sha256,
                } = &mut invalid.identity
                else {
                    unreachable!()
                };
                match attack {
                    "wrong profile environment" => {
                        profile.as_mut().unwrap().environment_id =
                            EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap()
                    }
                    "zero revision" => profile.as_mut().unwrap().profile_revision = 0,
                    "huge revision" => profile.as_mut().unwrap().profile_revision = u64::MAX,
                    "noncanonical profile" => {
                        profile.as_mut().unwrap().profile_id =
                            AccessProfileId::parse("profile-label").unwrap()
                    }
                    "empty hash" => *selection_sha256 = [0; 32],
                    "missing profile" => *profile = None,
                    _ => unreachable!(),
                }
            }
        }
        assert_eq!(
            invalid.validate(),
            Err(PlatformRuntimeError::Denied),
            "{attack}"
        );
    }
}

#[test]
fn owner_local_same_binding_fences_selection_and_identity_kind() {
    let session = owner_local(true);
    for attack in [
        "environment",
        "generation",
        "user",
        "organization",
        "profile",
        "revision",
        "hash",
        "placement",
        "hosted",
    ] {
        let mut changed = session.clone();
        match attack {
            "environment" => {
                changed.context.environment_id =
                    EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap()
            }
            "generation" => changed.context.environment_generation += 1,
            "user" => changed.context.user_id = OwnerId::parse("changed-owner").unwrap(),
            "organization" => {
                changed.context.organization_id = Some(OwnerId::parse("changed-org").unwrap())
            }
            "placement" => changed.context.placement = GrantPlacement::Platform,
            "hosted" => {
                changed.identity = RuntimeIdentity::Hosted {
                    relay: PlatformPodIdentity {
                        namespace: "synthetic".into(),
                        name: "relay".into(),
                        uid: Uuid::new_v4(),
                    },
                    workspace: PlatformPodIdentity {
                        namespace: "synthetic".into(),
                        name: "workspace".into(),
                        uid: Uuid::new_v4(),
                    },
                }
            }
            _ => {
                let RuntimeIdentity::OwnerLocal {
                    profile,
                    selection_sha256,
                } = &mut changed.identity
                else {
                    unreachable!()
                };
                match attack {
                    "profile" => {
                        profile.as_mut().unwrap().profile_id =
                            AccessProfileId::parse(Uuid::new_v4().to_string()).unwrap()
                    }
                    "revision" => profile.as_mut().unwrap().profile_revision += 1,
                    "hash" => selection_sha256[0] ^= 1,
                    _ => unreachable!(),
                }
            }
        }
        assert!(!session.same_binding(&changed), "{attack}");
    }
    let mut renewed = session.clone();
    renewed.identity_expires_at_unix += 1;
    assert!(session.same_binding(&renewed));
    // Expiry is not binding equality: the provider separately clamps the
    // returned session to its original deadline on every admission.
}

struct IdentityOnly(PlatformRuntimeSession);

#[async_trait]
impl PlatformRuntimeAuthority for IdentityOnly {
    async fn current_session(&self) -> Result<PlatformRuntimeSession, PlatformRuntimeError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn owner_local_identity_alone_cannot_issue_grant_descriptions() {
    let authority = IdentityOnly(owner_local(true));
    assert_eq!(
        authority.owner_local_grants(&authority.0).await,
        Err(PlatformRuntimeError::Denied)
    );
}

fn hosted_pods() -> (PlatformPodIdentity, PlatformPodIdentity) {
    let pod = |name: &str| PlatformPodIdentity {
        namespace: "synthetic-workloads".into(),
        name: name.into(),
        uid: Uuid::new_v4(),
    };
    (pod("relay"), pod("workspace"))
}

#[test]
fn hosted_constructor_rejects_owner_local_context_even_with_valid_pods() {
    let local = owner_local(true);
    let (relay, workspace) = hosted_pods();
    assert_eq!(
        PlatformRuntimeSession::new(
            relay,
            workspace,
            local.context,
            local.credential_owner,
            true,
            local.identity_expires_at_unix,
        ),
        Err(PlatformRuntimeError::Denied),
    );
}

fn permission() -> GrantPermission {
    GrantPermission {
        operation: BrokerOperationId::parse("responses").unwrap(),
        route: BrokerRouteId::parse("openai-api").unwrap(),
    }
}

fn description(session: &PlatformRuntimeSession) -> DerivedGrant {
    let RuntimeIdentity::OwnerLocal {
        profile: Some(profile),
        ..
    } = &session.identity
    else {
        panic!("synthetic grant requires an explicit selected profile");
    };
    DerivedGrant {
        environment_id: session.context.environment_id.clone(),
        environment_generation: session.context.environment_generation,
        profile: Some(GrantProfile {
            id: profile.profile_id.clone(),
            revision: profile.profile_revision,
        }),
        capability_slot: CapabilitySlot::codex(),
        credential_id: session
            .context
            .authorized_credentials
            .first()
            .unwrap()
            .clone(),
        credential_revocation_generation: 1,
        expires_at_unix: Some(session.identity_expires_at_unix),
        permissions: [permission()].into(),
    }
}

struct DescriptionsAuthority {
    session: Mutex<PlatformRuntimeSession>,
    descriptions: Mutex<Vec<DerivedGrant>>,
    ungranted_github: Mutex<codewire_access::UngrantedGitHub>,
    description_calls: AtomicUsize,
    /// When set, each grant evaluation waits for one `gate` permit, so a test
    /// can hold leases inside their authority work.
    gated: AtomicBool,
    gate: tokio::sync::Semaphore,
    inside: AtomicUsize,
    most_inside: AtomicUsize,
}

#[async_trait]
impl PlatformRuntimeAuthority for DescriptionsAuthority {
    async fn current_session(&self) -> Result<PlatformRuntimeSession, PlatformRuntimeError> {
        Ok(self.session.lock().unwrap().clone())
    }

    async fn mint_bedrock_web_identity_token(
        &self,
        org_id: &str,
        credential_id: &CredentialId,
    ) -> Result<Zeroizing<String>, PlatformRuntimeError> {
        Ok(Zeroizing::new(format!(
            "eyJhbGciOiJFUzI1NiJ9.{org_id}.{}",
            credential_id.as_str()
        )))
    }

    async fn owner_local_grants(
        &self,
        expected: &PlatformRuntimeSession,
    ) -> Result<AvailableGrants, PlatformRuntimeError> {
        self.description_calls.fetch_add(1, Ordering::SeqCst);
        assert!(expected.same_binding(&self.session.lock().unwrap()));
        if self.gated.load(Ordering::SeqCst) {
            let inside = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
            self.most_inside.fetch_max(inside, Ordering::SeqCst);
            self.gate.acquire().await.unwrap().forget();
            self.inside.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(AvailableGrants {
            grants: self.descriptions.lock().unwrap().clone(),
            ungranted_github: *self.ungranted_github.lock().unwrap(),
            ..AvailableGrants::default()
        })
    }
}

struct ClosedDatabaseFixture {
    adapter: PlatformBrokerLeaseProvider<DescriptionsAuthority>,
    authority: Arc<DescriptionsAuthority>,
    kek: Arc<SyntheticKek>,
    pool: PgPool,
}

impl ClosedDatabaseFixture {
    async fn new(session: PlatformRuntimeSession, descriptions: Vec<DerivedGrant>) -> Self {
        // Reuse the existing synthetic lazy-pool boundary. Close before any
        // consumer can acquire a connection: no network or SQL can execute.
        // PoolClosed maps to Unavailable, distinguishable from pre-read Denied.
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(100))
            .connect_lazy("postgresql://synthetic:synthetic@127.0.0.1:1/synthetic?sslmode=disable")
            .unwrap();
        pool.close().await;
        assert!(matches!(pool.acquire().await, Err(sqlx::Error::PoolClosed)));
        let kek = Arc::new(SyntheticKek::default());
        let catalog = codewire_access::builtin_provider_catalog();
        let credentials = Arc::new(PlatformCredentialStore::new(
            pool.clone(),
            kek.clone(),
            catalog.clone(),
        ));
        let profiles = PlatformAccessProfileStore::new(pool.clone(), catalog);
        let authority = Arc::new(DescriptionsAuthority {
            session: Mutex::new(session),
            descriptions: Mutex::new(descriptions),
            ungranted_github: Mutex::new(codewire_access::UngrantedGitHub::None),
            description_calls: AtomicUsize::new(0),
            gated: AtomicBool::new(false),
            gate: tokio::sync::Semaphore::new(0),
            inside: AtomicUsize::new(0),
            most_inside: AtomicUsize::new(0),
        });
        let adapter =
            PlatformBrokerLeaseProvider::connect(authority.clone(), credentials, profiles)
                .await
                .unwrap();
        Self {
            adapter,
            authority,
            kek,
            pool,
        }
    }

    async fn assert_admit_error(&self, expected: BrokerLeaseError) {
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            self.adapter.admit(&CapabilitySlot::codex(), permission()),
        )
        .await
        .expect("synthetic denial tried to wait for a database or upstream");
        assert!(matches!(result, Err(error) if error == expected));
        assert_eq!(self.kek.generate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(self.kek.unwrap_calls.load(Ordering::SeqCst), 0);
        assert!(self.pool.is_closed());
    }
}

/// Owner-local twin of `an_unconnected_github_choice_leases_as_needing_reconnect`:
/// an owner-local profile that includes GitHub with no current connection admits
/// as `NeedsReconnect` (never `NotSelected`), an unauthorized connection stays a
/// bare denial, and an unselected slot stays `NotSelected`.
#[tokio::test]
async fn owner_local_unconnected_github_choice_admits_as_needing_reconnect() {
    let session = owner_local(true);
    let fixture = ClosedDatabaseFixture::new(session, vec![]).await;
    let github_permission = GrantPermission {
        operation: BrokerOperationId::parse("git-http").unwrap(),
        route: BrokerRouteId::parse("github-git").unwrap(),
    };
    for (ungranted, expected) in [
        (
            codewire_access::UngrantedGitHub::NotConnected,
            BrokerLeaseError::ReconnectRequired(codewire_access::WithheldReason::NeedsReconnect),
        ),
        (
            codewire_access::UngrantedGitHub::NotAuthorized,
            BrokerLeaseError::Denied,
        ),
        (
            codewire_access::UngrantedGitHub::None,
            BrokerLeaseError::NotSelected,
        ),
    ] {
        *fixture.authority.ungranted_github.lock().unwrap() = ungranted;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            fixture
                .adapter
                .admit(&CapabilitySlot::github(), github_permission.clone()),
        )
        .await
        .expect("owner-local github refusal tried to wait for a database or upstream");
        assert_eq!(result.err(), Some(expected), "{ungranted:?}");
        assert_eq!(fixture.kek.generate_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.kek.unwrap_calls.load(Ordering::SeqCst), 0);
        assert!(fixture.pool.is_closed());
    }
}

#[tokio::test]
async fn owner_local_admit_rejects_malformed_grants_before_credential_lookup() {
    let session = owner_local(true);
    let valid = description(&session);
    let fixture = ClosedDatabaseFixture::new(session, vec![valid.clone()]).await;
    // Positive discriminator: a well-bound description reaches record lookup
    // and the deliberately closed pool, not an accidental policy denial.
    fixture
        .assert_admit_error(BrokerLeaseError::Unavailable)
        .await;
    let mut expected_calls = 1;
    for attack in [
        "environment",
        "generation",
        "profile",
        "revision",
        "credential",
        "slot",
        "permission",
        "empty",
        "bad trailing grant",
    ] {
        let mut invalid = valid.clone();
        match attack {
            "environment" => {
                invalid.environment_id = EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap()
            }
            "generation" => invalid.environment_generation += 1,
            "profile" => {
                invalid.profile.as_mut().unwrap().id =
                    AccessProfileId::parse(Uuid::new_v4().to_string()).unwrap()
            }
            "revision" => invalid.profile.as_mut().unwrap().revision += 1,
            "credential" => {
                invalid.credential_id = CredentialId::parse(Uuid::new_v4().to_string()).unwrap()
            }
            "slot" => invalid.capability_slot = CapabilitySlot::github(),
            "permission" => invalid.permissions.clear(),
            "bad trailing grant" => invalid.profile.as_mut().unwrap().revision += 1,
            "empty" => {}
            _ => unreachable!(),
        }
        *fixture.authority.descriptions.lock().unwrap() = match attack {
            "empty" => vec![],
            "bad trailing grant" => vec![valid.clone(), invalid],
            _ => vec![invalid],
        };
        // With no grant for the requested slot the lease names it unselected;
        // every other malformed grant is a bare denial. Neither reaches a
        // credential lookup.
        let expected = match attack {
            "slot" | "empty" => BrokerLeaseError::NotSelected,
            _ => BrokerLeaseError::Denied,
        };
        fixture.assert_admit_error(expected).await;
        expected_calls += 1;
        assert_eq!(
            fixture.authority.description_calls.load(Ordering::SeqCst),
            expected_calls,
            "{attack}"
        );
    }
}

#[tokio::test]
async fn admission_timing_counts_each_authority_grant_and_record_call() {
    let session = owner_local(true);
    let valid = description(&session);
    let fixture = ClosedDatabaseFixture::new(session, vec![valid]).await;
    let counts = |timings: &crate::timing::Timings| {
        (
            timings.authority.count,
            timings.grants.count,
            timings.record.count,
            timings.material_read.count,
        )
    };
    // Admission and a lease each begin with one authority check, one grant
    // evaluation and one record read. That read fails on the closed pool, before
    // any material read or later authority check.
    let (admitted, timings) = crate::timing::measure(
        fixture
            .adapter
            .admit(&CapabilitySlot::codex(), permission()),
    )
    .await;
    assert!(matches!(admitted, Err(BrokerLeaseError::Unavailable)));
    assert_eq!(counts(&timings), (1, 1, 1, 0));
    let (leased, timings) = crate::timing::measure(fixture.adapter.lease_operation(
        Uuid::new_v4(),
        CapabilitySlot::codex(),
        permission().operation,
        permission().route,
    ))
    .await;
    assert!(matches!(leased, Err(BrokerLeaseError::Unavailable)));
    assert_eq!(counts(&timings), (1, 1, 1, 0));
    assert_eq!(timings.resolve.count, 0);
    assert_eq!(
        fixture.authority.description_calls.load(Ordering::SeqCst),
        2
    );
}

fn lease_operation(
    adapter: &PlatformBrokerLeaseProvider<DescriptionsAuthority>,
) -> impl Future<Output = Result<PlatformCredentialLease, BrokerLeaseError>> + '_ {
    adapter.lease_operation(
        Uuid::new_v4(),
        CapabilitySlot::codex(),
        permission().operation,
        permission().route,
    )
}

#[tokio::test]
async fn lease_budget_bounds_concurrent_leases_and_queues_the_rest() {
    const CAPACITY: usize = 2;
    const LEASES: usize = 5;
    let session = owner_local(true);
    let valid = description(&session);
    let mut fixture = ClosedDatabaseFixture::new(session, vec![valid]).await;
    let budget = LeaseBudget::new(CAPACITY);
    fixture.adapter.leases = Some(budget.clone());
    let authority = fixture.authority.clone();
    authority.gated.store(true, Ordering::SeqCst);
    let leases = futures::future::join_all((0..LEASES).map(|_| lease_operation(&fixture.adapter)));
    let release = async {
        for released in 0..LEASES {
            // Quiescent: the budget is full of leases inside authority work
            // and every other lease is queued for a slot, not failed.
            let inside = CAPACITY.min(LEASES - released);
            tokio::time::timeout(Duration::from_secs(1), async {
                while authority.inside.load(Ordering::SeqCst) != inside
                    || budget.available() != CAPACITY - inside
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("leases did not settle inside the budget");
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert_eq!(authority.inside.load(Ordering::SeqCst), inside);
            assert_eq!(
                authority.description_calls.load(Ordering::SeqCst),
                released + inside
            );
            authority.gate.add_permits(1);
        }
    };
    let (results, ()) = tokio::join!(leases, release);
    // Every lease ran its authority work, then failed only on the closed pool.
    assert!(
        results
            .iter()
            .all(|result| matches!(result, Err(BrokerLeaseError::Unavailable)))
    );
    assert_eq!(authority.description_calls.load(Ordering::SeqCst), LEASES);
    assert_eq!(authority.most_inside.load(Ordering::SeqCst), CAPACITY);
    assert_eq!(budget.available(), CAPACITY);
}

#[tokio::test]
async fn a_queued_lease_waits_until_its_identity_expiry_and_no_longer() {
    let (log, _guard) = crate::timing::tests::TimingLog::install();
    let session = owner_local(true);
    let expires_at = session.identity_expires_at_unix;
    let valid = description(&session);
    let mut fixture = ClosedDatabaseFixture::new(session, vec![valid]).await;
    let budget = LeaseBudget::new(1);
    let held = Arc::clone(&budget.permits).try_acquire_owned().unwrap();
    fixture.adapter.leases = Some(budget.clone());
    tokio::time::pause();
    // The lease turns the identity expiry into a wait from the wall clock
    // when it queues, which lies between these two reads: the wait is
    // bounded by them however long fixture setup or a runner stall takes.
    // tokio rounds a timer up to its next millisecond.
    let at_most = expires_at - unix_now().unwrap();
    let started = tokio::time::Instant::now();
    let (leased, timings) = crate::timing::measure(lease_operation(&fixture.adapter)).await;
    let waited = started.elapsed();
    let more_than = expires_at - unix_now().unwrap() - 1;
    assert!(matches!(leased, Err(BrokerLeaseError::Unavailable)));
    assert!(waited > Duration::from_secs(more_than));
    assert!(waited <= Duration::from_secs(at_most) + Duration::from_millis(1));
    // Timing uses wall-clock time, which this paused test does not advance.
    assert_eq!(timings.lease_wait.count, 1);
    // It never started authority, database or KEK work.
    assert_eq!(timings.authority.count, 0);
    assert_eq!(
        fixture.authority.description_calls.load(Ordering::SeqCst),
        0
    );
    assert_eq!(fixture.kek.unwrap_calls.load(Ordering::SeqCst), 0);
    let rejected: Vec<_> = log
        .lines()
        .into_iter()
        .inspect(crate::timing::tests::assert_secret_free)
        .filter(|line| line["fields"]["event"] == "capacity_rejected")
        .map(|line| line["fields"].clone())
        .collect();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0]["limit"], "broker_leases");
    assert_eq!(rejected[0]["operation"], "lease");
    assert_eq!(rejected[0]["capacity"], 1);
    assert_eq!(rejected[0]["in_use"], 1);
    // A closed budget (service shutdown) fails a lease at once.
    budget.close();
    let started = tokio::time::Instant::now();
    assert!(matches!(
        lease_operation(&fixture.adapter).await,
        Err(BrokerLeaseError::Unavailable)
    ));
    assert_eq!(started.elapsed(), Duration::ZERO);
    drop(held);
}

#[tokio::test]
async fn owner_local_app_only_admit_never_asks_for_profile_grants_or_material() {
    let fixture =
        ClosedDatabaseFixture::new(owner_local(false), vec![description(&owner_local(true))]).await;
    fixture.assert_admit_error(BrokerLeaseError::Denied).await;
    assert_eq!(
        fixture.authority.description_calls.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn connected_owner_local_session_rejects_rebinding_before_grant_dispatch() {
    let original = owner_local(true);
    let fixture = ClosedDatabaseFixture::new(original.clone(), vec![description(&original)]).await;
    for attack in [
        "environment",
        "generation",
        "user",
        "organization",
        "profile",
        "revision",
        "hash",
        "authorized credentials",
        "personal policy",
        "hosted",
    ] {
        let mut changed = original.clone();
        match attack {
            "environment" => {
                changed.context.environment_id =
                    EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap();
                let RuntimeIdentity::OwnerLocal {
                    profile: Some(profile),
                    ..
                } = &mut changed.identity
                else {
                    unreachable!()
                };
                profile.environment_id = changed.context.environment_id.clone();
            }
            "generation" => changed.context.environment_generation += 1,
            "user" => {
                changed.context.user_id = OwnerId::parse("changed-owner").unwrap();
                changed.credential_owner = Owner::User(changed.context.user_id.clone());
            }
            "organization" => {
                changed.context.organization_id = Some(OwnerId::parse("changed-org").unwrap())
            }
            "authorized credentials" => {
                changed.context.authorized_credentials =
                    [CredentialId::parse(Uuid::new_v4().to_string()).unwrap()].into()
            }
            "personal policy" => changed.context.allow_personal_credentials = false,
            "hosted" => {
                let (relay, workspace) = hosted_pods();
                changed.identity = RuntimeIdentity::Hosted { relay, workspace };
                changed.context.placement = GrantPlacement::Platform;
            }
            _ => {
                let RuntimeIdentity::OwnerLocal {
                    profile: Some(profile),
                    selection_sha256,
                } = &mut changed.identity
                else {
                    unreachable!()
                };
                match attack {
                    "profile" => {
                        profile.profile_id =
                            AccessProfileId::parse(Uuid::new_v4().to_string()).unwrap()
                    }
                    "revision" => profile.profile_revision += 1,
                    "hash" => selection_sha256[0] ^= 1,
                    _ => unreachable!(),
                }
            }
        }
        // Each replacement is independently valid. The connected original
        // binding, not malformed-shape rejection, must stop its adoption.
        assert!(changed.validate().is_ok(), "{attack}");
        *fixture.authority.session.lock().unwrap() = changed;
        assert_eq!(
            fixture.adapter.session().await,
            Err(BrokerLeaseError::Denied),
            "{attack}"
        );
        fixture.assert_admit_error(BrokerLeaseError::Denied).await;
        assert_eq!(
            fixture.authority.description_calls.load(Ordering::SeqCst),
            0,
            "{attack}"
        );
    }
}

#[tokio::test]
async fn connected_owner_local_session_clamps_original_and_newly_shorter_expiry() {
    let original = owner_local(true);
    let original_expiry = original.identity_expires_at_unix;
    let mut fixture =
        ClosedDatabaseFixture::new(original.clone(), vec![description(&original)]).await;
    fixture
        .authority
        .session
        .lock()
        .unwrap()
        .identity_expires_at_unix = original_expiry + 3_600;
    assert_eq!(
        fixture
            .adapter
            .session()
            .await
            .unwrap()
            .identity_expires_at_unix,
        original_expiry
    );
    fixture
        .authority
        .session
        .lock()
        .unwrap()
        .identity_expires_at_unix = original_expiry - 10;
    assert_eq!(
        fixture
            .adapter
            .session()
            .await
            .unwrap()
            .identity_expires_at_unix,
        original_expiry - 10
    );
    fixture
        .authority
        .session
        .lock()
        .unwrap()
        .identity_expires_at_unix = unix_now().unwrap();
    assert_eq!(
        fixture.adapter.session().await,
        Err(BrokerLeaseError::Denied)
    );
    // Simulate the connected deadline elapsing without a real-time sleep: a
    // fresh authority response cannot revive that already-connected instance.
    fixture.adapter.session.identity_expires_at_unix = unix_now().unwrap();
    fixture
        .authority
        .session
        .lock()
        .unwrap()
        .identity_expires_at_unix = original_expiry + 3_600;
    assert_eq!(
        fixture.adapter.session().await,
        Err(BrokerLeaseError::Denied)
    );
    assert_eq!(
        fixture.authority.description_calls.load(Ordering::SeqCst),
        0
    );
    assert_eq!(fixture.kek.unwrap_calls.load(Ordering::SeqCst), 0);
    assert!(fixture.pool.is_closed());
}

#[test]
fn hosted_binding_follows_current_authorization_but_fences_every_coordinate() {
    let local = owner_local(true);
    let (relay, workspace) = hosted_pods();
    let context = GrantContext {
        placement: GrantPlacement::Platform,
        ..local.context.clone()
    };
    let session = PlatformRuntimeSession::new(
        relay,
        workspace,
        context,
        local.credential_owner.clone(),
        true,
        local.identity_expires_at_unix,
    )
    .unwrap();
    // Deleting and reconnecting GitHub changes only the authorized set.
    let mut reconnected = session.clone();
    reconnected.context.authorized_credentials =
        [CredentialId::parse(Uuid::new_v4().to_string()).unwrap()]
            .into_iter()
            .collect();
    assert!(session.same_authority(&reconnected));
    let mut deleted = session.clone();
    deleted.context.authorized_credentials.clear();
    assert!(session.same_authority(&deleted));
    for attack in [
        "environment",
        "generation",
        "user",
        "organization",
        "personal",
        "direct delivery",
        "relay",
        "owner",
    ] {
        let mut changed = session.clone();
        match attack {
            "environment" => {
                changed.context.environment_id =
                    EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap()
            }
            "generation" => changed.context.environment_generation += 1,
            "user" => changed.context.user_id = OwnerId::parse("changed-owner").unwrap(),
            "organization" => {
                changed.context.organization_id = Some(OwnerId::parse("changed-org").unwrap())
            }
            "personal" => {
                changed.context.allow_personal_credentials =
                    !changed.context.allow_personal_credentials
            }
            // A rebind that changes which credential confirmed it.
            "direct delivery" => changed.direct_delivery = !changed.direct_delivery,
            "relay" => changed.relay_mut().uid = Uuid::new_v4(),
            "owner" => changed.credential_owner = Owner::User(OwnerId::parse("other").unwrap()),
            _ => unreachable!(),
        }
        assert!(!session.same_authority(&changed), "{attack}");
    }
}

#[test]
fn lease_authority_is_the_same_response_apart_from_expiry() {
    let local = owner_local(true);
    let (relay, workspace) = hosted_pods();
    let session = PlatformRuntimeSession::new(
        relay,
        workspace,
        GrantContext {
            placement: GrantPlacement::Platform,
            ..local.context.clone()
        },
        local.credential_owner.clone(),
        true,
        local.identity_expires_at_unix,
    )
    .unwrap();
    for changed_expiry in [
        session.identity_expires_at_unix - 10,
        session.identity_expires_at_unix + 3_600,
    ] {
        let mut renewed = session.clone();
        renewed.identity_expires_at_unix = changed_expiry;
        assert!(session.same_except_expiry(&renewed));
    }
    for attack in [
        "authorized set cleared",
        "authorized set replaced",
        "environment",
        "generation",
        "placement",
        "user",
        "organization",
        "personal",
        "direct delivery",
        "relay",
        "workspace",
        "identity kind",
        "owner",
    ] {
        let mut changed = session.clone();
        match attack {
            "authorized set cleared" => changed.context.authorized_credentials.clear(),
            // A GitHub reconnect: the hosted binding still matches.
            "authorized set replaced" => {
                changed.context.authorized_credentials =
                    [CredentialId::parse(Uuid::new_v4().to_string()).unwrap()].into()
            }
            "environment" => {
                changed.context.environment_id =
                    EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap()
            }
            "generation" => changed.context.environment_generation += 1,
            "placement" => changed.context.placement = GrantPlacement::PlatformToLocal,
            "user" => changed.context.user_id = OwnerId::parse("changed-owner").unwrap(),
            "organization" => {
                changed.context.organization_id = Some(OwnerId::parse("changed-org").unwrap())
            }
            "personal" => {
                changed.context.allow_personal_credentials =
                    !changed.context.allow_personal_credentials
            }
            "direct delivery" => changed.direct_delivery = !changed.direct_delivery,
            "relay" => changed.relay_mut().uid = Uuid::new_v4(),
            "workspace" => changed.workspace_mut().uid = Uuid::new_v4(),
            "identity kind" => changed.identity = local.identity.clone(),
            "owner" => changed.credential_owner = Owner::User(OwnerId::parse("other").unwrap()),
            _ => unreachable!(),
        }
        if attack.starts_with("authorized set") {
            assert!(session.same_authority(&changed), "{attack}");
        }
        assert!(!session.same_except_expiry(&changed), "{attack}");
    }
    // An owner-local selection is held to the same exact response.
    let mut renewed = local.clone();
    renewed.identity_expires_at_unix += 3_600;
    assert!(local.same_except_expiry(&renewed));
    let mut replaced = local.clone();
    replaced.context.authorized_credentials =
        [CredentialId::parse(Uuid::new_v4().to_string()).unwrap()].into();
    assert!(!local.same_except_expiry(&replaced));
}

#[test]
fn host_session_validates_relay_and_host_id_and_follows_authorized_credentials() {
    let (relay, _workspace) = hosted_pods();
    let host_id = Uuid::new_v4();
    let expiry = unix_now().unwrap() + 600;
    let user = OwnerId::parse("host-user").unwrap();
    let context = GrantContext {
        environment_id: EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap(),
        environment_generation: 2,
        placement: GrantPlacement::Platform,
        user_id: user.clone(),
        organization_id: Some(OwnerId::parse("host-org").unwrap()),
        allow_personal_credentials: true,
        authorized_credentials: [CredentialId::parse(Uuid::new_v4().to_string()).unwrap()].into(),
    };
    let owner = Owner::User(user);
    let vm_id = Uuid::new_v4();
    let vm_gen = 5_u64;
    let host_identity = PlatformHostIdentity {
        host_id,
        vm_environment_id: vm_id,
        vm_generation: vm_gen,
    };
    let session = PlatformRuntimeSession::host(
        relay.clone(),
        host_identity,
        context.clone(),
        owner.clone(),
        true,
        expiry,
    )
    .expect("valid host session");
    assert_eq!(session.wire_coordinates(), Ok((vm_id, vm_gen)));

    // Nil host_id, nil vm_id, zero vm_gen, or non-Platform placement is refused.
    assert_eq!(
        PlatformRuntimeSession::host(
            relay.clone(),
            PlatformHostIdentity {
                host_id: Uuid::nil(),
                ..host_identity
            },
            context.clone(),
            owner.clone(),
            true,
            expiry,
        ),
        Err(PlatformRuntimeError::Denied)
    );
    assert_eq!(
        PlatformRuntimeSession::host(
            relay.clone(),
            PlatformHostIdentity {
                vm_environment_id: Uuid::nil(),
                ..host_identity
            },
            context.clone(),
            owner.clone(),
            true,
            expiry,
        ),
        Err(PlatformRuntimeError::Denied)
    );
    assert_eq!(
        PlatformRuntimeSession::host(
            relay.clone(),
            PlatformHostIdentity {
                vm_generation: 0,
                ..host_identity
            },
            context.clone(),
            owner.clone(),
            true,
            expiry,
        ),
        Err(PlatformRuntimeError::Denied)
    );
    let mut local_placement = context.clone();
    local_placement.placement = GrantPlacement::PlatformToLocal;
    assert_eq!(
        PlatformRuntimeSession::host(
            relay.clone(),
            host_identity,
            local_placement,
            owner.clone(),
            true,
            expiry,
        ),
        Err(PlatformRuntimeError::Denied)
    );

    // Changing host_id or VM identity breaks authority; updating authorized_credentials stays within the binding.
    let other_host = PlatformRuntimeSession::host(
        relay.clone(),
        PlatformHostIdentity {
            host_id: Uuid::new_v4(),
            ..host_identity
        },
        context.clone(),
        owner.clone(),
        true,
        expiry,
    )
    .unwrap();
    assert!(!session.same_authority(&other_host));

    let other_vm = PlatformRuntimeSession::host(
        relay.clone(),
        PlatformHostIdentity {
            vm_environment_id: Uuid::new_v4(),
            ..host_identity
        },
        context.clone(),
        owner.clone(),
        true,
        expiry,
    )
    .unwrap();
    assert!(!session.same_authority(&other_vm));

    let mut updated_creds = context;
    updated_creds.authorized_credentials =
        [CredentialId::parse(Uuid::new_v4().to_string()).unwrap()].into();
    let reauthorized =
        PlatformRuntimeSession::host(relay, host_identity, updated_creds, owner, true, expiry)
            .unwrap();
    assert!(session.same_authority(&reauthorized));
    assert!(!session.same_except_expiry(&reauthorized));
}

#[tokio::test]
async fn platform_broker_lease_provider_wires_bedrock_web_identity_mint_to_authority() {
    let session = owner_local(true);
    let env_id = session.context.environment_id.clone();
    let org_id = session
        .context
        .organization_id
        .clone()
        .expect("synthetic session has org_id");
    let cred_id = CredentialId::parse("cred-bedrock-oidc-hosted").unwrap();
    let fixture = ClosedDatabaseFixture::new(session, Vec::new()).await;

    let jwt = fixture
        .adapter
        .mint_bedrock_web_identity_token(&cred_id, &env_id)
        .await
        .expect("hosted provider delegates bedrock OIDC minting to runtime authority");
    assert_eq!(
        jwt.as_str(),
        format!(
            "eyJhbGciOiJFUzI1NiJ9.{}.{}",
            org_id.as_str(),
            cred_id.as_str()
        )
    );

    // Cross-environment mismatch fails closed without minting.
    let other_env = EnvironmentId::parse(Uuid::new_v4().to_string()).unwrap();
    assert_eq!(
        fixture
            .adapter
            .mint_bedrock_web_identity_token(&cred_id, &other_env)
            .await
            .err(),
        Some(BrokerLeaseError::Denied)
    );

    // Clearing organization_id on the live session fails closed.
    fixture
        .authority
        .session
        .lock()
        .unwrap()
        .context
        .organization_id = None;
    assert_eq!(
        fixture
            .adapter
            .mint_bedrock_web_identity_token(&cred_id, &env_id)
            .await
            .err(),
        Some(BrokerLeaseError::Denied)
    );
}
