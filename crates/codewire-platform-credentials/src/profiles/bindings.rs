//! An environment's binding to a profile revision: create, replace, read and
//! delete, each under the fence its caller holds.

use super::*;

/// Result of admitting a pending generation-0 environment's access profile
/// binding under an already-locked owner and profile. Carries the locked
/// credential metadata so the caller can insert the binding row in the same
/// CTE as the environment row and compute withheld-credential notices with no
/// extra database queries.
#[derive(Debug)]
pub struct AdmittedPendingBinding {
    pub credentials: BTreeMap<CredentialId, CredentialMetadata>,
    pub github_connection_id: Option<CredentialId>,
    pub confirmed_by: Option<String>,
    pub confirmed_by_user_token: Option<String>,
}

#[derive(sqlx::FromRow)]
struct LockedProfileEntryRow {
    id: String,
    name: String,
    revision: i64,
    capability_slot: Option<String>,
    credential_id: Option<String>,
}

fn assemble_locked_profile(
    owner: &Owner,
    expected_id: Option<&AccessProfileId>,
    rows: Vec<LockedProfileEntryRow>,
) -> Result<AccessProfile, Error> {
    let Some(first) = rows.first() else {
        return Err(Error::NotFound);
    };
    let id = match expected_id {
        Some(id) => id.clone(),
        None => AccessProfileId::parse(first.id.clone()).map_err(|_| Error::CorruptRecord)?,
    };
    let name = AccessProfileName::parse(first.name.clone()).map_err(|_| Error::CorruptRecord)?;
    let revision = positive(first.revision)?;
    let mut entry_rows = Vec::with_capacity(rows.len());
    for row in rows {
        match (row.capability_slot, row.credential_id) {
            (Some(slot), Some(cred)) => entry_rows.push((slot, cred)),
            (None, None) => {}
            _ => return Err(Error::CorruptRecord),
        }
    }
    let (entries, bound_entries) = parse_profile_entry_rows(entry_rows)?;
    Ok(AccessProfile {
        id,
        placement: Placement::Platform,
        owner: owner.clone(),
        name,
        revision,
        entries,
        bound_entries,
    })
}

/// Single-statement CTE that resolves the personal owner's active GitHub OAuth
/// connection (when `$4` is true) and SHARE-locks every requested profile
/// credential plus that connection in deterministic ascending byte order.
/// Fails closed if more than one active GitHub connection exists or any
/// requested credential belongs to another owner.
const LOCK_PROFILE_CREDENTIALS_WITH_GITHUB: &str = r#"WITH RECURSIVE
gh AS MATERIALIZED (
    SELECT id
      FROM platform_credentials
     WHERE $4::boolean
       AND user_id = $2
       AND organization_id IS NULL
       AND provider = 'github'
       AND authentication_kind = 'oauth'
       AND status = 'active'
       AND (expires_at_unix IS NULL OR expires_at_unix > extract(epoch FROM clock_timestamp()))
     ORDER BY id
     LIMIT 2
),
gh_meta AS MATERIALIZED (
    SELECT COUNT(*)::int AS gh_count,
           MIN(id) AS gh_id
      FROM gh
),
target_ids AS MATERIALIZED (
    SELECT CASE
               WHEN (SELECT gh_count FROM gh_meta) > 1 THEN ARRAY[]::text[]
               ELSE ARRAY(
                   SELECT id
                     FROM (
                         SELECT DISTINCT id
                           FROM (
                               SELECT unnest($1::text[]) AS id
                               UNION ALL
                               SELECT gh_id AS id
                                 FROM gh_meta
                                WHERE gh_count = 1 AND gh_id IS NOT NULL
                           ) combined
                     ) dedup
                    ORDER BY id COLLATE "C"
               )
           END AS ids
),
locked AS (
    SELECT 1 AS ordinal,
           t.ids[1] AS credential_id,
           l.provider, l.authentication_kind, l.display_name, l.account_hint,
           l.status, l.expires_at_unix, l.revocation_generation
      FROM target_ids AS t
      LEFT JOIN LATERAL (
          SELECT f.*
            FROM public.codewire_platform_lock_credential(t.ids[1], $2::text, $3::text) AS f
           LIMIT 1
      ) AS l ON true
     WHERE cardinality(t.ids) >= 1
    UNION ALL
    SELECT previous.ordinal + 1,
           t.ids[previous.ordinal + 1] AS credential_id,
           l.provider, l.authentication_kind, l.display_name, l.account_hint,
           l.status, l.expires_at_unix, l.revocation_generation
      FROM locked AS previous
      CROSS JOIN target_ids AS t
      LEFT JOIN LATERAL (
          SELECT f.*
            FROM public.codewire_platform_lock_credential(
                t.ids[previous.ordinal + 1], $2::text, $3::text
            ) AS f
           LIMIT 1
      ) AS l ON true
     WHERE previous.ordinal < cardinality(t.ids)
)
SELECT m.gh_count,
       m.gh_id,
       locked.ordinal,
       locked.credential_id,
       locked.provider,
       locked.authentication_kind,
       locked.display_name,
       locked.account_hint,
       locked.status,
       locked.expires_at_unix,
       locked.revocation_generation,
       k.found AS public_key_found,
       k.ssh_public_key,
       k.ssh_fingerprint,
       k.registry_binding,
       k.bound_binding,
       CASE
           WHEN locked.credential_id IS NOT NULL AND locked.provider IS NULL THEN EXISTS (
               SELECT 1 FROM public.platform_credentials AS any_owner
                WHERE any_owner.id = locked.credential_id
           )
           ELSE false
       END AS exists_for_other_owner
  FROM gh_meta AS m
  LEFT JOIN locked ON true
  LEFT JOIN LATERAL (
      SELECT true AS found,
             c.ssh_public_key,
             c.ssh_fingerprint,
             c.registry_binding::text AS registry_binding,
             c.bound_binding::text AS bound_binding
        FROM public.platform_credentials AS c
       WHERE c.id = locked.credential_id
         AND (c.user_id = $2::text OR c.organization_id = $3::text)
  ) AS k ON true
 ORDER BY locked.ordinal NULLS FIRST"#;

#[derive(sqlx::FromRow)]
struct LockedProfileCredentialRow {
    gh_count: i32,
    gh_id: Option<String>,
    ordinal: Option<i32>,
    credential_id: Option<String>,
    #[sqlx(flatten)]
    credential: LockedCredentialRow,
}

async fn lock_profile_credentials_strict(
    tx: &mut Transaction<'_, Postgres>,
    profile: &AccessProfile,
) -> Result<
    (
        BTreeMap<CredentialId, CredentialMetadata>,
        Option<CredentialId>,
    ),
    Error,
> {
    let ids: Vec<&CredentialId> = profile
        .entries
        .values()
        .chain(profile.bound_entries.values())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let include_github = profile.includes_github() && matches!(profile.owner, Owner::User(_));
    if ids.is_empty() && !include_github {
        return Ok((BTreeMap::new(), None));
    }
    let (user_id, organization_id) = owner_columns(&profile.owner);
    let rows: Vec<LockedProfileCredentialRow> =
        sqlx::query_as(LOCK_PROFILE_CREDENTIALS_WITH_GITHUB)
            .bind(ids.iter().map(|id| id.as_str()).collect::<Vec<_>>())
            .bind(user_id)
            .bind(organization_id)
            .bind(include_github)
            .fetch_all(&mut **tx)
            .await
            .map_err(database_error)?;
    let Some(first) = rows.first() else {
        return Err(Error::DatabaseUnavailable);
    };
    if first.gh_count > 1 {
        return Err(Error::CorruptRecord);
    }
    let github_connection_id = match (include_github, first.gh_count, first.gh_id.as_deref()) {
        (true, 1, Some(id)) => Some(CredentialId::parse(id).map_err(|_| Error::CorruptRecord)?),
        (true, 0, None) | (false, _, _) => None,
        _ => return Err(Error::CorruptRecord),
    };
    let mut expected_ids: BTreeSet<CredentialId> = ids.into_iter().cloned().collect();
    if let Some(ref gh_id) = github_connection_id {
        expected_ids.insert(gh_id.clone());
    }
    if expected_ids.is_empty() {
        return Ok((BTreeMap::new(), None));
    }
    let expected: Vec<CredentialId> = expected_ids.into_iter().collect();
    if rows.len() != expected.len() {
        return Err(Error::DatabaseUnavailable);
    }
    let mut credentials = BTreeMap::new();
    for (index, (row, expected_id)) in rows.into_iter().zip(expected).enumerate() {
        if row.ordinal.and_then(|o| usize::try_from(o).ok()) != Some(index + 1) {
            return Err(Error::DatabaseUnavailable);
        }
        if row.credential_id.as_deref() != Some(expected_id.as_str()) {
            return Err(Error::DatabaseUnavailable);
        }
        if row.credential.exists_for_other_owner {
            return Err(Error::NotFound);
        }
        let metadata = row.credential.metadata(&profile.owner, &expected_id)?;
        credentials.insert(expected_id, metadata);
    }
    Ok((credentials, github_connection_id))
}

impl PlatformAccessProfileStore {
    /// Load and SHARE-lock a profile and its entries in one SQL round-trip
    /// when the caller already holds the owner lock in `tx`.
    pub async fn get_locked_owner_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &Owner,
        id: &AccessProfileId,
        revision: Option<u64>,
    ) -> Result<AccessProfile, Error> {
        let (user_id, organization_id) = owner_columns(owner);
        let requested_revision = revision.map(generation).transpose()?;
        let rows: Vec<LockedProfileEntryRow> = sqlx::query_as(
            "WITH locked AS ( \
                 SELECT name, current_revision \
                   FROM public.codewire_platform_lock_profile($1::text, $2::text, $3::text) \
             ), \
             target AS ( \
                 SELECT l.name, COALESCE($4::bigint, l.current_revision) AS revision \
                   FROM locked l \
             ), \
             rev AS ( \
                 SELECT t.name, t.revision \
                   FROM target t \
                   JOIN platform_access_profile_revisions r \
                     ON r.profile_id = $1::text AND r.revision = t.revision \
             ) \
             SELECT $1::text AS id, rev.name, rev.revision, e.capability_slot, e.credential_id \
               FROM rev \
               LEFT JOIN platform_access_profile_entries e \
                 ON e.profile_id = $1::text AND e.revision = rev.revision \
              ORDER BY e.capability_slot",
        )
        .bind(id.as_str())
        .bind(user_id)
        .bind(organization_id)
        .bind(requested_revision)
        .fetch_all(&mut **tx)
        .await
        .map_err(database_error)?;
        assemble_locked_profile(owner, Some(id), rows)
    }

    /// Resolve a profile by name, SHARE-lock it, verify its current revision,
    /// and load its entries in one SQL round-trip when the caller already
    /// holds the owner lock in `tx`.
    pub async fn resolve_locked_owner_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &Owner,
        name: &AccessProfileName,
    ) -> Result<AccessProfile, Error> {
        let (user_id, organization_id) = owner_columns(owner);
        let rows: Vec<LockedProfileEntryRow> = sqlx::query_as(
            "WITH found AS ( \
                 SELECT id FROM platform_access_profiles \
                  WHERE (user_id=$1 OR organization_id=$2) AND lower(name)=lower($3) \
                  FOR SHARE \
             ), \
             locked AS ( \
                 SELECT f.id, l.name, l.current_revision \
                   FROM found f \
                   CROSS JOIN LATERAL public.codewire_platform_lock_profile(f.id, $1::text, $2::text) l \
             ), \
             rev AS ( \
                 SELECT l.id, l.name, l.current_revision AS revision \
                   FROM locked l \
                   JOIN platform_access_profile_revisions r \
                     ON r.profile_id = l.id AND r.revision = l.current_revision \
             ) \
             SELECT rev.id, rev.name, rev.revision, e.capability_slot, e.credential_id \
               FROM rev \
               LEFT JOIN platform_access_profile_entries e \
                 ON e.profile_id = rev.id AND e.revision = rev.revision \
              ORDER BY e.capability_slot",
        )
        .bind(user_id)
        .bind(organization_id)
        .bind(name.as_str())
        .fetch_all(&mut **tx)
        .await
        .map_err(database_error)?;
        assemble_locked_profile(owner, None, rows)
    }

    /// Admit credentials and personal confirmation for a newly-inserted
    /// generation-0 pending environment when the caller already holds the
    /// owner locks and has already locked `profile` in `tx`.
    ///
    /// Uses one batched recursive-CTE query (`LOCK_CREDENTIALS_IN_ORDER`) in
    /// strict fail-closed mode instead of 2 queries per credential.
    pub async fn admit_pending_binding_for_locked_profile_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        profile: &AccessProfile,
        binding: &EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<AdmittedPendingBinding, Error> {
        validate_binding(context, binding)?;
        if context.environment_generation != 0 || context.placement != GrantPlacement::Platform {
            return Err(Error::InvalidInput);
        }
        if context.organization_id.is_none() {
            return Err(Error::InvalidInput);
        }
        if binding.profile_id != profile.id || binding.profile_revision != profile.revision {
            return Err(Error::InvalidInput);
        }
        validate_personal_confirmation(context, profile, personal_confirmation)?;
        let (credentials, github_connection_id) =
            lock_profile_credentials_strict(tx, profile).await?;
        validate_profile_entries(profile, &credentials, &self.catalog).map_err(access_error)?;
        for credential in credentials.values() {
            let authorized = context.authorized_credentials.contains(&credential.id)
                || github_connection_id.as_ref() == Some(&credential.id);
            if !authorized {
                return Err(Error::UnsupportedEntry);
            }
        }
        let (confirmed_by, confirmed_by_user_token) = personal_confirmation.columns();
        Ok(AdmittedPendingBinding {
            credentials,
            github_connection_id,
            confirmed_by: confirmed_by.map(str::to_owned),
            confirmed_by_user_token: confirmed_by_user_token.map(str::to_owned),
        })
    }

    /// The context must already authorize this exact environment and selection.
    /// This does not increment or invent an environment operation generation.
    /// Personal confirmation is an explicit per-call choice attributed to the
    /// authenticated creator, not identity proof from an unchecked request ID.
    /// Organization selections supply `None`; personal selections must supply
    /// the exact profile owner, with the credential that confirmed, and remain
    /// permitted by current context policy. Each write replaces both stored
    /// confirmations, so a rebind never keeps the earlier caller's.
    pub async fn create_binding(
        &self,
        context: &GrantContext,
        binding: EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<EnvironmentAccessBinding, Error> {
        let mut tx = self.begin_transaction().await?;
        let binding = self
            .create_binding_in(&mut tx, context, binding, personal_confirmation)
            .await?;
        tx.commit().await.map_err(database_error)?;
        Ok(binding)
    }

    /// Compose a binding write with the caller's authorization row locks in one
    /// transaction. The caller owns commit/rollback; all store fences still run.
    pub async fn create_binding_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        binding: EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<EnvironmentAccessBinding, Error> {
        validate_binding(context, &binding)?;
        lock_environment(tx, context, RuntimeFence::Metadata, true).await?;
        self.admit_binding(tx, context, &binding, personal_confirmation)
            .await?;
        let (confirmed_by, confirmed_by_user_token) = personal_confirmation.columns();
        sqlx::query(
            "INSERT INTO platform_environment_access_bindings \
             (environment_id,profile_id,profile_revision,personal_owner_confirmed_by, \
             personal_owner_confirmed_by_user_token) VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(binding.environment_id.as_str())
        .bind(binding.profile_id.as_str())
        .bind(generation(binding.profile_revision)?)
        .bind(confirmed_by)
        .bind(confirmed_by_user_token)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
        Ok(binding)
    }

    /// Admit only metadata for a newly inserted pending environment at operation
    /// generation zero. This never derives a grant or invents a future operation.
    /// The caller must authorize creator/membership and compose the new row and
    /// creator ACL in this same transaction. Runtime APIs still require a
    /// positive, admitted operation generation and a running environment.
    pub async fn create_pending_binding_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        binding: EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<EnvironmentAccessBinding, Error> {
        validate_binding(context, &binding)?;
        if context.environment_generation != 0 || context.placement != GrantPlacement::Platform {
            return Err(Error::InvalidInput);
        }
        let organization = context
            .organization_id
            .as_ref()
            .ok_or(Error::InvalidInput)?;
        lock_owner(tx, &Owner::User(context.user_id.clone())).await?;
        lock_owner(tx, &Owner::Organization(organization.clone())).await?;
        let pending: Option<bool> = sqlx::query_scalar(
            "SELECT environment_operation_generation=0 AND state='pending' AND desired_state='started' \
             AND deletion_requested_at IS NULL AND type='sandbox' FROM environments \
             WHERE id=$1 AND created_by=$2 AND org_id=$3 FOR UPDATE",
        )
        .bind(context.environment_id.as_str())
        .bind(context.user_id.as_str())
        .bind(organization.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?;
        match pending {
            None => return Err(Error::NotFound),
            Some(false) => return Err(Error::StaleEnvironment),
            Some(true) => {}
        }
        let profile = profile_for_context(tx, context, &binding).await?;
        validate_personal_confirmation(context, &profile, personal_confirmation)?;
        let credentials = load_credentials(tx, &profile).await?;
        validate_profile_entries(&profile, &credentials, &self.catalog).map_err(access_error)?;
        // A credential that needs Reconnect does not block the Sandbox: like a
        // missing GitHub connection, only its capability is unavailable until
        // the owner reconnects it. Runtime admission withholds it per slot.
        for credential in credentials.values() {
            if !context.authorized_credentials.contains(&credential.id) {
                return Err(Error::UnsupportedEntry);
            }
        }
        let (confirmed_by, confirmed_by_user_token) = personal_confirmation.columns();
        sqlx::query(
            "INSERT INTO platform_environment_access_bindings \
             (environment_id,profile_id,profile_revision,personal_owner_confirmed_by, \
             personal_owner_confirmed_by_user_token) VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(binding.environment_id.as_str())
        .bind(binding.profile_id.as_str())
        .bind(generation(binding.profile_revision)?)
        .bind(confirmed_by)
        .bind(confirmed_by_user_token)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
        Ok(binding)
    }

    /// Rebinding never inherits prior consent, including rebinding the same
    /// immutable revision. The caller must explicitly confirm it again.
    pub async fn replace_binding(
        &self,
        context: &GrantContext,
        expected: &EnvironmentAccessBinding,
        replacement: EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<EnvironmentAccessBinding, Error> {
        let mut tx = self.begin_transaction().await?;
        let binding = self
            .replace_binding_in(
                &mut tx,
                context,
                expected,
                replacement,
                personal_confirmation,
            )
            .await?;
        tx.commit().await.map_err(database_error)?;
        Ok(binding)
    }

    /// Transaction-composable exact CAS, retaining every revision/owner fence.
    pub async fn replace_binding_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        expected: &EnvironmentAccessBinding,
        replacement: EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<EnvironmentAccessBinding, Error> {
        validate_binding(context, expected)?;
        validate_binding(context, &replacement)?;
        lock_environment(tx, context, RuntimeFence::Metadata, true).await?;
        if load_binding(tx, context).await?.binding != *expected {
            return Err(Error::StaleBinding);
        }
        self.admit_binding(tx, context, &replacement, personal_confirmation)
            .await?;
        let (confirmed_by, confirmed_by_user_token) = personal_confirmation.columns();
        sqlx::query(
            "UPDATE platform_environment_access_bindings SET profile_id=$2,profile_revision=$3, \
             personal_owner_confirmed_by=$4,personal_owner_confirmed_by_user_token=$5, \
             updated_at=now() WHERE environment_id=$1",
        )
        .bind(replacement.environment_id.as_str())
        .bind(replacement.profile_id.as_str())
        .bind(generation(replacement.profile_revision)?)
        .bind(confirmed_by)
        .bind(confirmed_by_user_token)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
        Ok(replacement)
    }

    pub async fn get_binding(
        &self,
        context: &GrantContext,
    ) -> Result<EnvironmentAccessBinding, Error> {
        Ok(self.get_binding_metadata(context).await?.binding)
    }

    /// Atomically inspect exact binding metadata, including missing consent.
    /// Neither this result nor an enrollment/membership decision grants use.
    pub async fn get_binding_metadata(
        &self,
        context: &GrantContext,
    ) -> Result<PlatformBindingMetadata, Error> {
        let mut tx = self.begin_transaction().await?;
        let binding = self.get_binding_metadata_in(&mut tx, context).await?;
        tx.commit().await.map_err(database_error)?;
        Ok(binding)
    }

    /// Compose a metadata-only read with the caller's current authority locks.
    pub async fn get_binding_metadata_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
    ) -> Result<PlatformBindingMetadata, Error> {
        lock_environment(tx, context, RuntimeFence::Metadata, false).await?;
        let binding = load_binding(tx, context).await?;
        profile_for_context(tx, context, &binding.binding).await?;
        Ok(binding)
    }

    /// `get_binding_metadata`, then `get_revision(owner, bound profile, bound
    /// revision)`, in one transaction: the two profile reads of runtime
    /// authority. The outer error is the binding read's. The inner result is
    /// the revision read's, which a caller consults only after it has compared
    /// the binding with its own scope, as when the reads were separate.
    ///
    /// `owner` must be the context's user or organization. Both are already
    /// locked by the binding read, so the revision read takes no new lock: it
    /// re-locks rows this transaction holds and reads the same immutable
    /// revision, which is the separate reads when nothing commits between them.
    ///
    /// Runtime authority calls this on every resolve, so it uses the merged
    /// statements `ENVIRONMENT_FENCE` and `BOUND_PROFILE`, whose residual
    /// differences from the separate statements are documented there. Every
    /// other caller keeps `get_binding_metadata` and `get_revision`.
    pub async fn get_binding_metadata_and_revision(
        &self,
        context: &GrantContext,
        owner: &Owner,
    ) -> Result<(PlatformBindingMetadata, Result<AccessProfile, Error>), Error> {
        let context_owner = match owner {
            Owner::User(id) => *id == context.user_id,
            Owner::Organization(id) => context.organization_id.as_ref() == Some(id),
        };
        if !context_owner {
            return Err(Error::InvalidInput);
        }
        let mut tx = self.begin_transaction().await?;
        lock_runtime_environment(&mut tx, context, RuntimeFence::Metadata).await?;
        let bound = load_bound_profile(&mut tx, context, Some(owner))
            .await?
            .ok_or(Error::NotFound)?;
        tx.commit().await.map_err(database_error)?;
        let revision = bound.owner_revision.ok_or(Error::InvalidInput)?;
        Ok((bound.binding, revision))
    }

    pub async fn delete_binding(
        &self,
        context: &GrantContext,
        expected: &EnvironmentAccessBinding,
    ) -> Result<(), Error> {
        let mut tx = self.begin_transaction().await?;
        self.delete_binding_in(&mut tx, context, expected).await?;
        tx.commit().await.map_err(database_error)
    }

    /// Compose clearing an exact binding with the caller's authorization locks.
    pub async fn delete_binding_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        expected: &EnvironmentAccessBinding,
    ) -> Result<(), Error> {
        validate_binding(context, expected)?;
        lock_environment(tx, context, RuntimeFence::Metadata, true).await?;
        if load_binding(tx, context).await?.binding != *expected {
            return Err(Error::StaleBinding);
        }
        profile_for_context(tx, context, expected).await?;
        sqlx::query("DELETE FROM platform_environment_access_bindings WHERE environment_id=$1")
            .bind(context.environment_id.as_str())
            .execute(&mut **tx)
            .await
            .map_err(database_error)?;
        Ok(())
    }
}
