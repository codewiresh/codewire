//! One-launch application values, inside the isolated credential process.
//! Only the authenticated runtime's immutable source selection is readable.
//! Capture and final comparison share the writers' tenant advisory locks;
//! OpenBao/decryption happen outside SQL locks. Only recipient ciphertext leaves.

use std::collections::{BTreeMap, BTreeSet};

use codewire_access::{ApplicationSecretKey, EnvironmentId};
use codewire_credential_broker::platform::{
    PlatformRuntimeAuthority, PlatformRuntimeError as Error,
};
use codewire_daemon_proto::codewire::bridge::v1;
use codewire_project::PlatformProjectionSelection;
use codewire_protected_store::secret_envelope::{
    DekContext, EncryptedTenantSecret, KekProvider, KekProviderKind, SecretCoordinates, WrappedDek,
    decrypt_secret,
};
use codewire_workload_secrets::{
    EnvironmentProjection, MAX_ENVIRONMENT_PROJECTION_BYTES, MAX_WORKLOAD_SECRET_VALUE_BYTES,
    MAX_WORKLOAD_SECRETS, ProjectionContext, WorkloadSecretSource,
    resolve_workload_secret_metadata, seal_environment_projection, validate_projection_recipient,
    validate_workload_secret_key,
};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::authority::{
    KubernetesPlatformRuntimeAuthority, RuntimeAuthorityMode, SCOPE_QUERY, Scope, host,
};

#[cfg(feature = "enrollment")]
mod boot_record;
mod bound;
#[cfg(feature = "enrollment")]
pub(crate) mod composition;

#[cfg(feature = "enrollment")]
pub(crate) use boot_record::boot_record_in;
#[cfg(feature = "enrollment")]
pub(crate) use bound::FirstBind;

#[derive(Clone, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct ProjectionMetadata {
    pub(crate) organization_selected: bool,
    pub(crate) user_placement: Option<String>,
    pub(crate) project_reference: Option<String>,
    pub(crate) credential_reference: Option<String>,
    pub(crate) ordinary_keys: Vec<String>,
    pub(crate) selection_valid: bool,
}

impl ProjectionMetadata {
    pub(crate) fn selection(
        &self,
        scope: &Scope,
        reserved_keys: BTreeSet<String>,
    ) -> Result<PlatformProjectionSelection, Error> {
        self.selection_for(
            &scope.creator,
            &scope.organization,
            scope.profile_id.as_deref(),
            scope.profile_revision,
            reserved_keys,
        )
    }

    pub(crate) fn selection_for(
        &self,
        creator: &str,
        organization: &str,
        profile_id: Option<&str>,
        profile_revision: Option<i64>,
        reserved_keys: BTreeSet<String>,
    ) -> Result<PlatformProjectionSelection, Error> {
        if !self.selection_valid
            || self
                .user_placement
                .as_deref()
                .is_some_and(|placement| placement != "platform")
            || self.ordinary_keys.len() > MAX_WORKLOAD_SECRETS
        {
            return Err(Error::Denied);
        }
        let profile = match (&self.credential_reference, profile_id, profile_revision) {
            (None, None, None) => None,
            (Some(reference), Some(id), Some(revision)) if revision > 0 => {
                if exact_id(reference)? != id {
                    return Err(Error::Denied);
                }
                Some((id.to_owned(), revision as u64))
            }
            _ => return Err(Error::Denied),
        };
        let (project_id, project_environment_id) = match self.project_reference.as_deref() {
            None => (None, None),
            Some(reference) => match reference.split_once('/') {
                None => (Some(exact_id(reference)?), None),
                Some((project_ref, env_ref)) if !env_ref.contains('/') => {
                    (Some(exact_id(project_ref)?), Some(exact_id(env_ref)?))
                }
                Some(_) => return Err(Error::Denied),
            },
        };
        let selection = PlatformProjectionSelection {
            creator: creator.to_owned(),
            organization: organization.to_owned(),
            organization_selected: self.organization_selected,
            project_id,
            project_environment_id,
            user_selected: self.user_placement.is_some(),
            profile,
            ordinary_keys: self.ordinary_keys.iter().cloned().collect(),
            reserved_keys,
        };
        if selection.ordinary_keys.len() != self.ordinary_keys.len() {
            return Err(Error::Denied);
        }
        selection.validate().map_err(|_| Error::Denied)?;
        Ok(selection)
    }
}

fn exact_id(reference: &str) -> Result<String, Error> {
    let raw = reference
        .strip_prefix("platform:id:")
        .ok_or(Error::Denied)?;
    let id = Uuid::parse_str(raw).map_err(|_| Error::Denied)?;
    if id.is_nil() || id.to_string() != raw {
        return Err(Error::Denied);
    }
    Ok(raw.to_owned())
}

pub(crate) const METADATA_QUERY: &str =
    "SELECT * FROM public.codewire_platform_projection_metadata($1)";

#[derive(PartialEq, Eq, sqlx::FromRow)]
struct KeyRow {
    key: String,
    scope: String,
    scope_id: String,
}

#[derive(PartialEq, Eq, sqlx::FromRow)]
struct EnvelopeRow {
    dek_id: String,
    scope: String,
    scope_id: String,
    // SQL bounds allocation even if a corrupt/old writer stored a huge value.
    ciphertext: Option<Vec<u8>>,
    nonce: Vec<u8>,
    format: i16,
    storage_contract_version: i16,
    /// The binding as text; `None` for a plain secret (#4003).
    binding: Option<String>,
    binding_id: Option<Uuid>,
    binding_generation: i64,
}

#[derive(PartialEq, Eq, sqlx::FromRow)]
struct DekRow {
    dek_id: String,
    scope: String,
    scope_id: String,
    provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: String,
    format: i16,
    revision: i64,
}

#[derive(PartialEq, Eq)]
enum Winner {
    /// Decrypted for the projection.
    Plain { path: String, envelope: EnvelopeRow },
    /// Never decrypted: its placeholder takes its value's place.
    Bound(bound::BoundSecret),
}

#[derive(PartialEq, Eq)]
pub(crate) struct Capture {
    inventories: Vec<(String, Vec<KeyRow>)>,
    winners: BTreeMap<String, Winner>,
    deks: BTreeMap<String, DekRow>,
    /// What the plain winners were checked against.
    first_bind: bound::FirstBind,
}

fn selected_winners(
    inventories: &[(String, Vec<KeyRow>)],
    selection: &PlatformProjectionSelection,
) -> Result<BTreeMap<String, String>, Error> {
    let mut source_paths = BTreeMap::new();
    let mut names = Vec::new();
    for (path, keys) in inventories {
        let source = source_for_path(path)?;
        if source_paths.insert(source, path).is_some() {
            return Err(Error::Denied);
        }
        for key in keys {
            if selection.reserved_keys.contains(&key.key) {
                return Err(Error::Denied);
            }
            names.push((source, key.key.as_str()));
        }
    }
    names.extend(
        selection
            .ordinary_keys
            .iter()
            .map(|key| (WorkloadSecretSource::ExplicitEnvironment, key.as_str())),
    );
    // Use the shared union bound INCLUDING ordinary configured keys, not a
    // separate 256-key allowance for each source/configuration collection.
    resolve_workload_secret_metadata(names)
        .map_err(|_| Error::Denied)?
        .into_iter()
        .filter(|entry| entry.source != WorkloadSecretSource::ExplicitEnvironment)
        .map(|entry| {
            Ok((
                entry.key,
                (*source_paths.get(&entry.source).ok_or(Error::Denied)?).clone(),
            ))
        })
        .collect()
}

fn source_for_path(path: &str) -> Result<WorkloadSecretSource, Error> {
    if path.starts_with("/org-secrets/") {
        Ok(WorkloadSecretSource::Organization)
    } else if path.starts_with("/projects/") {
        if path.contains("/environments/") {
            Ok(WorkloadSecretSource::ProjectEnvironment)
        } else {
            Ok(WorkloadSecretSource::Project)
        }
    } else if path.starts_with("/users/") {
        Ok(WorkloadSecretSource::User)
    } else {
        Err(Error::Denied)
    }
}

pub(crate) fn paths(selection: &PlatformProjectionSelection) -> Vec<String> {
    selection
        .source_identities()
        .into_iter()
        .map(|(_, path)| path)
        .collect()
}

// This is the existing PostgresSecretStore::lock_scope encoding, not another
// lock namespace. Tests bind the exact domain/length-prefix/BE-u64 recipe.
pub(crate) fn scope_lock_key(context: &DekContext) -> i64 {
    let mut hash = Sha256::new();
    hash.update(b"codewire/tenant-secret-scope-lock/v1\0");
    for field in [context.scope.as_str(), &context.scope_id] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    i64::from_be_bytes(hash.finalize()[..8].try_into().expect("SHA256 width"))
}

pub(crate) fn project_lock_arg(selection: &PlatformProjectionSelection) -> Option<String> {
    match (&selection.project_id, &selection.project_environment_id) {
        (Some(project_id), Some(env_id)) => Some(format!("{project_id}/{env_id}")),
        (Some(project_id), None) => Some(project_id.clone()),
        (None, _) => None,
    }
}

async fn capture<'a>(
    pool: &'a PgPool,
    scope: &Scope,
    expected_metadata: &ProjectionMetadata,
    selection: &PlatformProjectionSelection,
) -> Result<(Transaction<'a, Postgres>, Capture), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let lock_project = project_lock_arg(selection);
    let locked: bool = sqlx::query_scalar(
        "SELECT public.codewire_platform_lock_projection_authority($1,$2,$3,$4)",
    )
    .bind(&scope.environment_id)
    .bind(&scope.creator)
    .bind(&scope.organization)
    .bind(lock_project.as_deref())
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if !locked {
        return Err(Error::Denied);
    }
    let current_scope: Scope = sqlx::query_as(SCOPE_QUERY)
        .bind(&scope.environment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
    let current_metadata: ProjectionMetadata = sqlx::query_as(METADATA_QUERY)
        .bind(&scope.environment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
    if current_scope != *scope || current_metadata != *expected_metadata {
        return Err(Error::Denied);
    }
    // The Pod's first-bind record, frozen for its life (#4003): a secret
    // plain now is projected raw only when it was plain then, and keeps the
    // recorded placeholder when it was bound.
    let recorded: Option<String> = sqlx::query_scalar(FIRST_BIND_QUERY)
        .bind(&scope.pod_uid)
        .bind(&scope.environment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
    let first_bind = bound::FirstBind::hosted(&scope.environment_id, recorded.as_deref())?;
    let captured = capture_with(&mut tx, selection, first_bind).await?;
    Ok((tx, captured))
}

async fn capture_host<'a>(
    pool: &'a PgPool,
    target: &host::HostTarget,
    scope: &host::HostScope,
    expected_metadata: &ProjectionMetadata,
    selection: &PlatformProjectionSelection,
) -> Result<(Transaction<'a, Postgres>, Capture), Error> {
    let mut tx = pool.begin().await.map_err(|_| Error::Unavailable)?;
    let lock_project = project_lock_arg(selection);
    let locked: bool = sqlx::query_scalar(
        "SELECT public.codewire_platform_lock_projection_authority($1,$2,$3,$4)",
    )
    .bind(&scope.environment_id)
    .bind(&scope.creator)
    .bind(&scope.organization)
    .bind(lock_project.as_deref())
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if !locked {
        return Err(Error::Denied);
    }
    let admitted: bool = sqlx::query_scalar(
        "SELECT public.codewire_platform_lock_owner('host_environment:admit', $1)",
    )
    .bind(target.admit_arg())
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if !admitted {
        return Err(Error::Denied);
    }
    let current_scope: host::HostScope = sqlx::query_as(host::HOST_SCOPE_QUERY)
        .bind(&scope.environment_id)
        .bind(scope.generation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
    let current_metadata: ProjectionMetadata = sqlx::query_as(METADATA_QUERY)
        .bind(&scope.environment_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
    if current_scope != *scope || current_metadata != *expected_metadata {
        return Err(Error::Denied);
    }
    let first_bind = bound::FirstBind::hosted(&scope.environment_id, None)?;
    let captured = capture_with(&mut tx, selection, first_bind).await?;
    Ok((tx, captured))
}

/// The live binding's first-bind record of its bound secrets, as text; the
/// broker's login reads this one column of the binding beyond the scope's.
pub(crate) const FIRST_BIND_QUERY: &str = "SELECT bound_secrets::text FROM public.sandbox_workspace_bindings \
     WHERE pod_uid=$1 AND environment_id=$2 AND released_at IS NULL";

/// Capture the exact selected tenant-secret metadata while the caller retains
/// its own authority transaction. The caller must establish and retain its
/// identity/owner/source locks before this function; these advisory locks then
/// serialize the same tenant-secret scopes as their writers. Each plain
/// winner is checked against `first_bind`, what the local VM's boot
/// recorded.
#[cfg(feature = "enrollment")]
pub(crate) async fn capture_in(
    tx: &mut Transaction<'_, Postgres>,
    selection: &PlatformProjectionSelection,
    first_bind: FirstBind,
) -> Result<Capture, Error> {
    capture_with(tx, selection, first_bind).await
}

async fn capture_with(
    tx: &mut Transaction<'_, Postgres>,
    selection: &PlatformProjectionSelection,
    first_bind: bound::FirstBind,
) -> Result<Capture, Error> {
    let inventories = capture_inventories_in(tx, selection).await?;
    let winner_paths = selected_winners(&inventories, selection)?;
    capture_winners_in(tx, inventories, winner_paths, first_bind).await
}

async fn capture_inventories_in(
    tx: &mut Transaction<'_, Postgres>,
    selection: &PlatformProjectionSelection,
) -> Result<Vec<(String, Vec<KeyRow>)>, Error> {
    let paths = paths(selection);
    let mut locks = BTreeSet::new();
    for path in &paths {
        let context = DekContext::from_secret_path(path).map_err(|_| Error::Denied)?;
        locks.insert(scope_lock_key(&context));
    }
    for key in locks {
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(key)
            .execute(&mut **tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    }
    let mut inventories = Vec::new();
    for path in paths {
        let context = DekContext::from_secret_path(&path).map_err(|_| Error::Denied)?;
        let keys: Vec<KeyRow> = sqlx::query_as(
            "SELECT key,scope,scope_id FROM public.tenant_secrets WHERE path=$1 ORDER BY key LIMIT $2",
        ).bind(&path).bind((MAX_WORKLOAD_SECRETS + 1) as i64).fetch_all(&mut **tx).await
            .map_err(|_| Error::Unavailable)?;
        if keys.len() > MAX_WORKLOAD_SECRETS {
            return Err(Error::Denied);
        }
        for key in &keys {
            validate_workload_secret_key(&key.key).map_err(|_| Error::Denied)?;
            if key.scope != context.scope.as_str() || key.scope_id != context.scope_id {
                return Err(Error::Denied);
            }
        }
        inventories.push((path, keys));
    }
    Ok(inventories)
}

async fn capture_winners_in(
    tx: &mut Transaction<'_, Postgres>,
    inventories: Vec<(String, Vec<KeyRow>)>,
    winner_paths: BTreeMap<String, String>,
    first_bind: bound::FirstBind,
) -> Result<Capture, Error> {
    let mut captured = Capture {
        inventories,
        winners: BTreeMap::new(),
        deks: BTreeMap::new(),
        first_bind,
    };
    let mut encoded_len = 4_usize;
    for (key, path) in winner_paths {
        let context = DekContext::from_secret_path(&path).map_err(|_| Error::Denied)?;
        // A bound row's ciphertext is never selected.
        let envelope: EnvelopeRow = sqlx::query_as(
            "SELECT dek_id,scope,scope_id,CASE WHEN binding IS NULL \
             AND octet_length(ciphertext) BETWEEN 17 AND $3 \
             THEN ciphertext END AS ciphertext,nonce,format,storage_contract_version, \
             binding::text AS binding,binding_id,binding_generation \
             FROM public.tenant_secrets WHERE path=$1 AND key=$2",
        )
        .bind(&path)
        .bind(&key)
        .bind((MAX_WORKLOAD_SECRET_VALUE_BYTES + 16) as i32)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
        if envelope.scope != context.scope.as_str()
            || envelope.scope_id != context.scope_id
            || envelope.storage_contract_version != 1
            || envelope.format != 1
            || envelope.nonce.len() != 12
        {
            return Err(Error::Denied);
        }
        if let Some(binding) = &envelope.binding {
            let secret = bound::BoundSecret::from_row(
                &path,
                &key,
                binding,
                envelope.binding_id,
                envelope.binding_generation,
            )?;
            encoded_len = encoded_len
                .checked_add(secret.encoded_len())
                .filter(|len| *len <= MAX_ENVIRONMENT_PROJECTION_BYTES)
                .ok_or(Error::Denied)?;
            captured.winners.insert(key, Winner::Bound(secret));
            continue;
        }
        // Plain now: a secret the Pod recorded bound keeps its recorded
        // placeholder, and its row is never decrypted.
        let generation = u64::try_from(envelope.binding_generation).map_err(|_| Error::Denied)?;
        if let Some(secret) =
            captured
                .first_bind
                .plain_or_refuse(&path, &key, envelope.binding_id, generation)?
        {
            encoded_len = encoded_len
                .checked_add(secret.encoded_len())
                .filter(|len| *len <= MAX_ENVIRONMENT_PROJECTION_BYTES)
                .ok_or(Error::Denied)?;
            captured.winners.insert(key, Winner::Bound(secret));
            continue;
        }
        let ciphertext = envelope.ciphertext.as_ref().ok_or(Error::Denied)?;
        encoded_len = encoded_len
            .checked_add(8 + key.len() + ciphertext.len() - 16)
            .ok_or(Error::Denied)?;
        if encoded_len > MAX_ENVIRONMENT_PROJECTION_BYTES {
            return Err(Error::Denied);
        }
        if !captured.deks.contains_key(&envelope.dek_id) {
            let dek: DekRow = sqlx::query_as(
                "SELECT dek_id,scope,scope_id,provider,key_name,key_version,wrapped_dek,format,revision \
                 FROM public.tenant_secret_deks WHERE dek_id=$1 AND scope=$2 AND scope_id=$3",
            ).bind(&envelope.dek_id).bind(&envelope.scope).bind(&envelope.scope_id)
                .fetch_optional(&mut **tx).await.map_err(|_| Error::Unavailable)?.ok_or(Error::Denied)?;
            if dek.provider != "openbao-transit"
                || dek.key_name != "tenant-dek"
                || dek.revision <= 0
                || dek.format != 1
                || dek.wrapped_dek.len() > 4096
            {
                return Err(Error::Denied);
            }
            captured.deks.insert(dek.dek_id.clone(), dek);
        }
        captured
            .winners
            .insert(key, Winner::Plain { path, envelope });
    }
    Ok(captured)
}

impl Capture {
    /// The projection's values: each plain winner decrypted, and each bound
    /// winner's placeholder under `application_key` for `environment`. A
    /// bound winner that can't have one refuses the whole projection by name
    /// before anything is decrypted.
    pub(crate) async fn decrypt(
        &self,
        provider: &dyn KekProvider,
        context: &ProjectionContext,
        application_key: Option<&ApplicationSecretKey>,
        environment: &EnvironmentId,
    ) -> Result<EnvironmentProjection, Error> {
        let mut entries = bound::placeholders_or_refuse(
            self.winners.values().filter_map(|winner| match winner {
                Winner::Bound(secret) => Some(secret),
                Winner::Plain { .. } => None,
            }),
            application_key,
            environment,
        )?;
        let plain = || {
            self.winners
                .iter()
                .filter_map(|(key, winner)| match winner {
                    Winner::Plain { path, envelope } => Some((key, path, envelope)),
                    Winner::Bound(_) => None,
                })
        };
        let mut deks = BTreeMap::new();
        for (id, row) in &self.deks {
            ensure_deadline(context)?;
            let (_, path, _) = plain()
                .find(|(_, _, envelope)| &envelope.dek_id == id)
                .ok_or(Error::Denied)?;
            let dek_context = DekContext::from_secret_path(path).map_err(|_| Error::Denied)?;
            let wrapped = WrappedDek {
                provider: KekProviderKind::OpenBaoTransit,
                key_name: row.key_name.clone(),
                key_version: u32::try_from(row.key_version)
                    .ok()
                    .filter(|v| *v > 0)
                    .ok_or(Error::Denied)?,
                ciphertext: row.wrapped_dek.as_bytes().to_vec(),
                nonce: None,
                format: row.format,
            };
            let dek = provider
                .unwrap(&dek_context, &wrapped)
                .await
                .map_err(|_| Error::Unavailable)?;
            ensure_deadline(context)?;
            deks.insert(id.clone(), dek);
        }
        for (key, path, row) in plain() {
            ensure_deadline(context)?;
            let dek_context = DekContext::from_secret_path(path).map_err(|_| Error::Denied)?;
            let coordinates = SecretCoordinates {
                context: &dek_context,
                path,
                key,
            };
            let envelope = EncryptedTenantSecret {
                ciphertext: row.ciphertext.as_ref().ok_or(Error::Denied)?.clone(),
                nonce: row.nonce.clone(),
                format: row.format,
            };
            let dek = deks.get(&row.dek_id).ok_or(Error::Denied)?;
            let value = decrypt_secret(dek, &coordinates, &envelope).map_err(|_| Error::Denied)?;
            entries.push((key.clone(), value));
        }
        EnvironmentProjection::from_entries(entries).map_err(|_| Error::Denied)
    }
}

impl KubernetesPlatformRuntimeAuthority {
    pub(crate) async fn project(
        &self,
        request: v1::EnvironmentProjectionRequest,
        application_key: Option<ApplicationSecretKey>,
    ) -> Result<Vec<u8>, Error> {
        if !request.local_inventories.is_empty() {
            return Err(Error::Denied);
        }
        let request_id = Uuid::parse_str(&request.request_id).map_err(|_| Error::Denied)?;
        if request_id.is_nil() || request_id.to_string() != request.request_id {
            return Err(Error::Denied);
        }
        let recipient: [u8; 32] = request
            .recipient_public_key
            .try_into()
            .map_err(|_| Error::Denied)?;
        validate_projection_recipient(recipient).map_err(|_| Error::Denied)?;
        let selection_sha256 = self.selection().sha256().map_err(|_| Error::Denied)?;
        if request.selection_sha256.as_slice() != selection_sha256 {
            return Err(Error::Denied);
        }
        let environment_id =
            EnvironmentId::parse(self.environment_id().to_owned()).map_err(|_| Error::Denied)?;
        let (wire_environment, operation_generation) = self.wire_coordinates()?;
        let context = ProjectionContext {
            environment_id: *wire_environment.as_bytes(),
            operation_generation,
            selection_sha256,
            deadline_unix_ms: request.deadline_unix_ms,
        };
        ensure_deadline(&context)?;
        // Original verified identity and monotonic request deadlines both bound
        // every awaited phase. Dropping the bridge task drops this owner/SQL tx.
        let remaining = context
            .deadline_unix_ms
            .checked_sub(unix_millis()?)
            .ok_or(Error::Denied)?;
        let work = async {
            self.current_session().await?;
            let (tx, captured) = self.capture_projection().await?;
            ensure_deadline(&context)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            let values = captured
                .decrypt(
                    self.authority.provider.as_ref(),
                    &context,
                    application_key.as_ref(),
                    &environment_id,
                )
                .await?;
            // Token rotation never extends this channel; both live identity
            // and canonical provider/source selection are checked again.
            self.current_session().await?;
            let (tx, current) = self.capture_projection().await?;
            if captured != current {
                return Err(Error::Denied);
            }
            self.ensure_live()?;
            ensure_deadline(&context)?;
            let sealed = seal_environment_projection(values, &context, recipient, unix_millis()?)
                .map_err(|_| Error::Denied)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            self.ensure_live()?;
            ensure_deadline(&context)?;
            Ok(sealed)
        };
        let bounded = match &self.mode {
            RuntimeAuthorityMode::Pod { identities, .. } => {
                tokio::time::timeout(
                    std::time::Duration::from_millis(remaining),
                    identities.bounded(work),
                )
                .await
            }
            RuntimeAuthorityMode::Host { identity, .. } => {
                tokio::time::timeout(
                    std::time::Duration::from_millis(remaining),
                    identity.bounded(work),
                )
                .await
            }
            RuntimeAuthorityMode::MetalV2 { identity, .. } => {
                tokio::time::timeout(
                    std::time::Duration::from_millis(remaining),
                    identity.bounded(work),
                )
                .await
            }
        };
        bounded.map_err(|_| Error::Denied)?
    }

    async fn capture_projection(&self) -> Result<(Transaction<'_, Postgres>, Capture), Error> {
        match &self.mode {
            RuntimeAuthorityMode::Pod { initial, .. } => {
                capture(
                    &self.authority.pool,
                    &initial.scope,
                    &initial.metadata,
                    &initial.selection,
                )
                .await
            }
            RuntimeAuthorityMode::MetalV2 { initial, .. } => {
                capture(
                    &self.authority.pool,
                    &initial.scope,
                    &initial.metadata,
                    &initial.selection,
                )
                .await
            }
            RuntimeAuthorityMode::Host {
                identity, initial, ..
            } => {
                capture_host(
                    &self.authority.pool,
                    &identity.target,
                    &initial.scope,
                    &initial.metadata,
                    &initial.selection,
                )
                .await
            }
        }
    }

    fn ensure_live(&self) -> Result<(), Error> {
        match &self.mode {
            RuntimeAuthorityMode::Pod { identities, .. } => identities.ensure_live(),
            RuntimeAuthorityMode::Host { identity, .. } => identity.ensure_live(),
            RuntimeAuthorityMode::MetalV2 { identity, .. } => identity.ensure_live(),
        }
    }
}

fn ensure_deadline(context: &ProjectionContext) -> Result<(), Error> {
    context
        .validate_at(unix_millis()?)
        .map_err(|_| Error::Denied)
}

fn unix_millis() -> Result<u64, Error> {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis(),
    )
    .map_err(|_| Error::Unavailable)
}

#[cfg(test)]
mod tests;
