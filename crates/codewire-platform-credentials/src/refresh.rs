//! Durable provider-operation coordination, not exactly-once OAuth delivery.
//!
//! Only an unstarted reservation can expire into a new attempt. Once start
//! commits, losing the caller or its acknowledgement never permits replay.
//! An unknown provider outcome is terminal until explicit owner replacement.
//! Protected result staging survives a lost promotion acknowledgement; neither
//! a stage nor a publication receipt admits a guest operation.

use std::fmt;

use codewire_access::{
    CREDENTIAL_REFRESH_EXECUTION_DEADLINE_SECONDS, CredentialAuthKind, CredentialId,
    CredentialStatus, Owner, OwnerId, ProviderId,
};
use codewire_protected_store::ProtectedValue;
use codewire_protected_store::secret_envelope::{
    GeneratedDek, SECRET_FORMAT_V1, SecretCoordinates, decrypt_secret, encrypt_secret,
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::model::auth_kind;
use crate::store::{
    MaterialRow, PreparedMaterial, check_owner, compare_version, database_error, delete_material,
    generation, insert_material, load_record, provider_call, require_oauth_refresh,
    validate_wrapper,
};
use crate::{
    CredentialRecord, CredentialVersion, PlatformCredentialError as Error, PlatformCredentialStore,
};

/// Authority-private durable state. `Committed` is only an exact-attempt
/// receipt, retained until a superseding attempt or owner mutation removes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuthRefreshState {
    Reserved,
    Started,
    Staged,
    Committed,
    Unknown,
    Cancelled,
    /// A started attempt the provider rate-limited (#4975): no refresh begins
    /// before its wait ends, and the next attempt cannot be rate-limited.
    RateLimited,
}

/// The bounds of a rate-limit wait, whatever the provider's `Retry-After`.
pub const RATE_LIMIT_WAIT_SECONDS: std::ops::RangeInclusive<u64> = 60..=600;

/// What a revoke may ask its provider about, from the journal (#4717).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationFence {
    /// No exchange had started, and none can begin until the revoke commits
    /// or `cancel_oauth_refresh` cancels this attempt.
    Fenced { attempt_id: Uuid },
    /// An exchange may already have rotated the stored token, so a
    /// provider's answer about it would not be about the live token.
    RotationPossible,
}

/// Material-free discovery for a trusted placement authority on any replica.
/// Neither an attempt ID nor a live deadline reconstructs a provider-send
/// permit. Live flags describe only the corresponding Reserved/Started phase
/// at the database-clock admission point; callers must use the mutation APIs
/// to recheck them. A committed attempt remains only a publication receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OAuthRefreshAttemptInfo {
    pub attempt_id: Uuid,
    pub expected: CredentialVersion,
    pub state: OAuthRefreshState,
    pub reservation_live: bool,
    pub execution_live: bool,
}

/// One material-free keep-alive candidate. Selection is only a hint: the
/// trusted refresh owner must still read this exact version and decide from
/// the material's own refresh time. It is not a send permit or a grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OAuthKeepAliveCandidate {
    pub owner: Owner,
    pub id: CredentialId,
    pub provider: ProviderId,
    pub authentication_kind: CredentialAuthKind,
    pub version: CredentialVersion,
}

/// One rotating credential form the keep-alive owner selects, with the age
/// after which its material is refreshed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OAuthKeepAliveForm {
    pub provider: ProviderId,
    pub authentication_kind: CredentialAuthKind,
    pub min_age_seconds: u64,
}

/// Bounds for one keep-alive page. Forms are closed by the caller.
const MAX_KEEPALIVE_PAGE: u32 = 1000;
const MAX_KEEPALIVE_FORMS: usize = 8;

impl OAuthRefreshState {
    fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "reserved" => Ok(Self::Reserved),
            "started" => Ok(Self::Started),
            "staged" => Ok(Self::Staged),
            "committed" => Ok(Self::Committed),
            "unknown" => Ok(Self::Unknown),
            "cancelled" => Ok(Self::Cancelled),
            "rate_limited" => Ok(Self::RateLimited),
            _ => Err(Error::CorruptRecord),
        }
    }
}

#[derive(Clone)]
struct Identity {
    owner: Owner,
    credential_id: CredentialId,
    expected: CredentialVersion,
    attempt_id: Uuid,
}

impl Identity {
    /// One line per durable refresh transition, so a refresh token spent or
    /// raced can be traced to its attempt and from there to the broker or
    /// keepalive that began it, which logs the same attempt id (#5957,
    /// #4002). The credential id, the attempt and generations only: never a
    /// token, an expiry or an account.
    fn log_transition(&self, outcome: &'static str, after: CredentialVersion) {
        tracing::info!(
            credential_id = self.credential_id.as_str(),
            attempt_id = %self.attempt_id,
            outcome,
            material_generation = self.expected.material_generation,
            revocation_generation = self.expected.revocation_generation,
            material_generation_after = after.material_generation,
            revocation_generation_after = after.revocation_generation,
            "provider credential refresh transition"
        );
    }

    fn new(
        owner: &Owner,
        id: &CredentialId,
        expected: CredentialVersion,
        attempt_id: Uuid,
    ) -> Result<Self, Error> {
        expected.replaced()?;
        if attempt_id.is_nil() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            owner: owner.clone(),
            credential_id: id.clone(),
            expected,
            attempt_id,
        })
    }
}

/// A non-cloneable, process-local prepared DEK. This is not permission to send
/// a provider request. Dropping the permit zeroizes its plaintext DEK.
pub struct PreparedOAuthRefresh {
    identity: Identity,
    next: CredentialRecord,
    generated: GeneratedDek,
}

/// One successful durable reserved-to-started transition. Only this permit
/// authorizes starting the provider exchange; it must never be reconstructed
/// from a `Started` state query after an ambiguous acknowledgement.
pub struct StartedOAuthRefresh(PreparedOAuthRefresh);

/// One immutable encrypted provider result. Reuse this exact object when a
/// stage acknowledgement is ambiguous; do not reissue the provider request.
pub struct PreparedOAuthRefreshResult {
    identity: Identity,
    material: PreparedMaterial,
}

impl fmt::Debug for PreparedOAuthRefresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedOAuthRefresh([REDACTED])")
    }
}

impl fmt::Debug for StartedOAuthRefresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StartedOAuthRefresh([REDACTED])")
    }
}

impl fmt::Debug for PreparedOAuthRefreshResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedOAuthRefreshResult([REDACTED])")
    }
}

impl StartedOAuthRefresh {
    /// The broker must validate the provider's canonical bundle and identity
    /// before this call. No provider request, database access, or OpenBao call
    /// occurs here; the DEK was prepared before request start.
    pub fn prepare_result(
        &self,
        value: &ProtectedValue,
    ) -> Result<PreparedOAuthRefreshResult, Error> {
        let context = self.0.next.context();
        let envelope = encrypt_secret(
            &self.0.generated.plaintext,
            &SecretCoordinates {
                context: &context,
                path: &self.0.next.path(),
                key: &self.0.next.key(),
            },
            value.expose_secret(),
        )
        .map_err(|_| Error::CorruptRecord)?;
        Ok(PreparedOAuthRefreshResult {
            identity: self.0.identity.clone(),
            material: PreparedMaterial {
                envelope,
                wrapped: self.0.generated.wrapped.clone(),
            },
        })
    }
}

impl PlatformCredentialStore {
    /// Select active, unexpired rotating credentials of a live owner whose
    /// current material may be at least its form's `min_age_seconds` old.
    /// `forms` names each provider and authentication kind once; only the
    /// refreshing OAuth kinds (`oauth`, `claude_sign_in`) are accepted, and a
    /// form selects exactly its own kind, so naming the Anthropic sign-in
    /// never selects a Claude subscription token. Results are ordered by ID
    /// after `after`, at most `limit` rows, and never include a credential
    /// with a live reservation or a started, staged or unknown attempt: those
    /// belong to their current owner or to recovery. Nor one whose
    /// rate-limit wait has not ended (#4975).
    ///
    /// Only a commit receipt for exactly the current generation dates the
    /// material (its reservation began just after the material's own refresh
    /// time was taken). Otherwise the record's creation time is used: a
    /// reconnect, cancelled reservation or rename leaves no exact timestamp,
    /// so the bound may select a recently replaced credential, never miss an
    /// old one. No material, DEK or KEK provider is touched here.
    pub async fn oauth_keepalive_candidates(
        &self,
        forms: &[OAuthKeepAliveForm],
        after: Option<&CredentialId>,
        limit: u32,
    ) -> Result<Vec<OAuthKeepAliveCandidate>, Error> {
        if forms.is_empty()
            || forms.len() > MAX_KEEPALIVE_FORMS
            || limit == 0
            || limit > MAX_KEEPALIVE_PAGE
        {
            return Err(Error::InvalidInput);
        }
        let mut names = Vec::with_capacity(forms.len());
        let mut kinds = Vec::with_capacity(forms.len());
        let mut ages = Vec::with_capacity(forms.len());
        for form in forms {
            if !matches!(
                form.authentication_kind,
                CredentialAuthKind::OAuth | CredentialAuthKind::ClaudeSignIn
            ) || names.iter().zip(&kinds).any(|(name, kind)| {
                *name == form.provider.as_str() && *kind == auth_kind(form.authentication_kind)
            }) {
                return Err(Error::InvalidInput);
            }
            names.push(form.provider.as_str());
            kinds.push(auth_kind(form.authentication_kind));
            ages.push(i64::try_from(form.min_age_seconds).map_err(|_| Error::InvalidInput)?);
        }
        let rows: Vec<KeepAliveRow> = sqlx::query_as(
            "SELECT c.id, c.user_id, c.organization_id, c.provider, c.authentication_kind, \
             c.revocation_generation, c.material_generation \
             FROM platform_credentials c \
             JOIN unnest($1::text[], $2::text[], $5::bigint[]) \
               AS k(provider, authentication_kind, min_age_seconds) \
               ON k.provider = c.provider AND k.authentication_kind = c.authentication_kind \
             LEFT JOIN platform_credential_refresh_attempts a ON a.credential_id = c.id \
             WHERE c.status = 'active' \
               AND (c.expires_at_unix IS NULL \
                    OR c.expires_at_unix > extract(epoch FROM clock_timestamp())) \
               AND ((c.user_id IS NOT NULL \
                     AND EXISTS (SELECT 1 FROM users u WHERE u.id = c.user_id)) \
                 OR (c.organization_id IS NOT NULL \
                     AND EXISTS (SELECT 1 FROM organizations o \
                                 WHERE o.id = c.organization_id AND o.deletion_state = 'active'))) \
               AND (a.credential_id IS NULL OR a.state IN ('committed', 'cancelled') \
                    OR (a.state = 'reserved' AND a.reserved_until <= clock_timestamp()) \
                    OR (a.state = 'rate_limited' AND a.rate_limited_until <= clock_timestamp())) \
               AND COALESCE(CASE WHEN a.state = 'committed' \
                                  AND a.expected_revocation_generation + 1 = c.revocation_generation \
                                  AND a.expected_material_generation + 1 = c.material_generation \
                                 THEN a.created_at END, \
                            c.created_at) \
                   <= clock_timestamp() - k.min_age_seconds * interval '1 second' \
               AND ($3::text IS NULL OR c.id > $3) \
             ORDER BY c.id LIMIT $4",
        )
        .bind(&names)
        .bind(&kinds)
        .bind(after.map(CredentialId::as_str))
        .bind(i64::from(limit))
        .bind(&ages)
        .fetch_all(self.pool())
        .await
        .map_err(database_error)?;
        rows.into_iter().map(KeepAliveRow::candidate).collect()
    }

    /// Reserve one exact credential version for at most 60 database-clock
    /// seconds before start. Duplicate attempt IDs do not yield another permit.
    /// All OpenBao work completes before reservation locks or provider start.
    /// While a rate-limit wait runs this refuses with the seconds left; the
    /// attempt begun after it is marked so it cannot be rate-limited again.
    pub async fn begin_oauth_refresh(
        &self,
        owner: &Owner,
        id: &CredentialId,
        expected: CredentialVersion,
        attempt_id: Uuid,
    ) -> Result<PreparedOAuthRefresh, Error> {
        let identity = Identity::new(owner, id, expected, attempt_id)?;
        let mut next = self.record(owner, id).await?;
        compare_version(&next, expected)?;
        require_oauth_refresh(&next)?;
        next.version = expected.replaced()?;
        next.metadata.revocation_generation = next.version.revocation_generation;
        let generated = provider_call(self.provider().generate(&next.context())).await?;
        validate_wrapper(&generated.wrapped, self.provider().kind())?;

        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, &identity).await?;
        compare_version(&current, expected)?;
        require_oauth_refresh(&current)?;
        if current.metadata.provider != next.metadata.provider
            || current.metadata.authentication_kind != next.metadata.authentication_kind
        {
            return Err(Error::CorruptRecord);
        }
        let mut after_rate_limit = false;
        if let Some(previous) = load_attempt(&mut tx, id).await? {
            if previous.attempt_id == attempt_id {
                return Err(Error::StaleRefresh);
            }
            // The mark outlives a retry that never started: only a published
            // refresh, which changes the generation, clears it.
            after_rate_limit = previous.after_rate_limit;
            match previous.state()? {
                OAuthRefreshState::Reserved if !previous.reservation_live => {}
                OAuthRefreshState::Committed => after_rate_limit = false,
                OAuthRefreshState::Cancelled => {}
                OAuthRefreshState::RateLimited => match previous.rate_limit_seconds_left {
                    Some(seconds) if seconds > 0 => {
                        return Err(Error::RefreshRateLimited {
                            retry_after_seconds: u64::try_from(seconds)
                                .map_err(|_| Error::CorruptRecord)?,
                        });
                    }
                    _ => after_rate_limit = true,
                },
                OAuthRefreshState::Unknown => return Err(Error::RefreshOutcomeUnknown),
                _ => return Err(Error::RefreshInProgress),
            }
            delete_refresh_attempt(&mut tx, id).await?;
        }
        sqlx::query("INSERT INTO platform_credential_refresh_attempts \
            (credential_id,attempt_id,expected_revocation_generation,expected_material_generation,state,reserved_until,after_rate_limit) \
            VALUES ($1,$2,$3,$4,'reserved',clock_timestamp()+interval '60 seconds',$5)")
            .bind(id.as_str()).bind(attempt_id)
            .bind(generation(expected.revocation_generation)?).bind(generation(expected.material_generation)?)
            .bind(after_rate_limit)
            .execute(&mut *tx).await.map_err(database_error)?;
        sqlx::query("INSERT INTO platform_credential_refresh_material \
            (attempt_id,kek_provider,key_name,key_version,wrapped_dek,wrapped_format) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(attempt_id).bind(generated.wrapped.provider.as_str()).bind(&generated.wrapped.key_name)
            .bind(i64::from(generated.wrapped.key_version)).bind(&generated.wrapped.ciphertext)
            .bind(generated.wrapped.format).execute(&mut *tx).await.map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        identity.log_transition("reserved", expected);
        Ok(PreparedOAuthRefresh {
            identity,
            next,
            generated,
        })
    }

    /// Consume the only prepared permit. An ambiguous database commit destroys
    /// this in-memory permit and leaves a possibly-started attempt, never a
    /// second permission to send. A caller must not retry the external exchange.
    pub async fn start_oauth_refresh(
        &self,
        prepared: PreparedOAuthRefresh,
    ) -> Result<StartedOAuthRefresh, Error> {
        let identity = &prepared.identity;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, identity).await?;
        compare_version(&current, identity.expected)?;
        require_oauth_refresh(&current)?;
        let attempt = exact_attempt(&mut tx, identity).await?;
        if attempt.state()? != OAuthRefreshState::Reserved || !attempt.reservation_live {
            return Err(Error::StaleRefresh);
        }
        let changed = sqlx::query("WITH admission_time AS (SELECT clock_timestamp() AS admitted_at) \
            UPDATE platform_credential_refresh_attempts SET state='started',started_at=admission_time.admitted_at, \
            started_until=admission_time.admitted_at+($2::bigint * interval '1 second'),updated_at=admission_time.admitted_at FROM admission_time \
            WHERE credential_id=$1 AND state='reserved' AND reserved_until>admission_time.admitted_at")
            .bind(identity.credential_id.as_str())
            .bind(i64::try_from(CREDENTIAL_REFRESH_EXECUTION_DEADLINE_SECONDS).map_err(|_| Error::InvalidInput)?)
            .execute(&mut *tx).await.map_err(database_error)?.rows_affected();
        if changed != 1 {
            return Err(Error::StaleRefresh);
        }
        tx.commit().await.map_err(database_error)?;
        identity.log_transition("started", identity.expected);
        Ok(StartedOAuthRefresh(prepared))
    }

    /// Durably retain an exact encrypted result. Same-result retries are
    /// harmless; another envelope for the same attempt cannot replace it.
    /// Initial staging rechecks the durable execution deadline at its final
    /// state-transition fence. Already staged results remain recoverable after
    /// that horizon.
    pub async fn stage_oauth_refresh(
        &self,
        result: &PreparedOAuthRefreshResult,
    ) -> Result<(), Error> {
        let identity = &result.identity;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, identity).await?;
        let attempt = exact_attempt(&mut tx, identity).await?;
        if attempt.state()? == OAuthRefreshState::Committed {
            return Err(Error::StaleRefresh);
        }
        // Staged proves the provider answered and rotated the refresh token:
        // an attempt staged and never committed is a spent token.
        let mut staged_now = false;
        compare_version(&current, identity.expected)?;
        require_oauth_refresh(&current)?;
        match attempt.state()? {
            OAuthRefreshState::Staged => {
                let existing = load_staged(self, &mut tx, identity.attempt_id).await?;
                if existing.wrapped != result.material.wrapped
                    || existing.envelope != result.material.envelope
                {
                    return Err(Error::StaleRefresh);
                }
            }
            OAuthRefreshState::Started => {
                if !attempt.execution_live {
                    return Err(Error::StaleRefresh);
                }
                let wrapped = &result.material.wrapped;
                let changed = sqlx::query("UPDATE platform_credential_refresh_material SET ciphertext=$2,nonce=$3,format=$4 \
                    WHERE attempt_id=$1 AND ciphertext IS NULL AND nonce IS NULL AND format IS NULL \
                    AND kek_provider=$5 AND key_name=$6 AND key_version=$7 AND wrapped_dek=$8 AND wrapped_format=$9")
                    .bind(identity.attempt_id).bind(&result.material.envelope.ciphertext)
                    .bind(&result.material.envelope.nonce).bind(SECRET_FORMAT_V1)
                    .bind(wrapped.provider.as_str()).bind(&wrapped.key_name).bind(i64::from(wrapped.key_version))
                    .bind(&wrapped.ciphertext).bind(wrapped.format)
                    .execute(&mut *tx).await.map_err(database_error)?.rows_affected();
                if changed != 1 {
                    return Err(Error::CorruptRecord);
                }
                let changed = sqlx::query("UPDATE platform_credential_refresh_attempts SET state='staged',updated_at=clock_timestamp() \
                    WHERE credential_id=$1 AND state='started' AND started_until>clock_timestamp()")
                    .bind(identity.credential_id.as_str()).execute(&mut *tx).await.map_err(database_error)?.rows_affected();
                if changed != 1 {
                    return Err(Error::StaleRefresh);
                }
                staged_now = true;
            }
            OAuthRefreshState::Unknown => return Err(Error::RefreshOutcomeUnknown),
            _ => return Err(Error::StaleRefresh),
        }
        tx.commit().await.map_err(database_error)?;
        if staged_now {
            identity.log_transition("staged", identity.expected);
        }
        Ok(())
    }

    /// Promote the already staged envelope without repeating the OAuth provider
    /// exchange. A KEK unwrap authenticates durable staging outside DB locks;
    /// an outage leaves that result available for a later recovery attempt.
    /// A repeated committed receipt reports that attempt's version, not current
    /// authorization or permission to use material.
    pub async fn promote_oauth_refresh(
        &self,
        owner: &Owner,
        id: &CredentialId,
        expected: CredentialVersion,
        attempt_id: Uuid,
    ) -> Result<CredentialVersion, Error> {
        let identity = Identity::new(owner, id, expected, attempt_id)?;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let mut current = lock_record(self, &mut tx, &identity).await?;
        let attempt = exact_attempt(&mut tx, &identity).await?;
        if attempt.state()? == OAuthRefreshState::Committed {
            tx.commit().await.map_err(database_error)?;
            return expected.replaced();
        }
        compare_version(&current, expected)?;
        require_oauth_refresh(&current)?;
        if attempt.state()? != OAuthRefreshState::Staged {
            return Err(if attempt.state()? == OAuthRefreshState::Unknown {
                Error::RefreshOutcomeUnknown
            } else {
                Error::StaleRefresh
            });
        }
        let authenticated = load_staged(self, &mut tx, attempt_id).await?;
        tx.commit().await.map_err(database_error)?;
        current.version = expected.replaced()?;
        current.metadata.revocation_generation = current.version.revocation_generation;
        let context = current.context();
        let dek = provider_call(self.provider().unwrap(&context, &authenticated.wrapped)).await?;
        let plaintext = decrypt_secret(
            &dek,
            &SecretCoordinates {
                context: &context,
                path: &current.path(),
                key: &current.key(),
            },
            &authenticated.envelope,
        )
        .map_err(|_| Error::CorruptRecord)?;
        drop(plaintext);
        drop(dek);

        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let latest = lock_record(self, &mut tx, &identity).await?;
        let attempt = exact_attempt(&mut tx, &identity).await?;
        if attempt.state()? == OAuthRefreshState::Committed {
            tx.commit().await.map_err(database_error)?;
            return expected.replaced();
        }
        compare_version(&latest, expected)?;
        require_oauth_refresh(&latest)?;
        if attempt.state()? != OAuthRefreshState::Staged {
            return Err(Error::StaleRefresh);
        }
        if latest.metadata.provider != current.metadata.provider
            || latest.metadata.authentication_kind != current.metadata.authentication_kind
        {
            return Err(Error::CorruptRecord);
        }
        let material = load_staged(self, &mut tx, attempt_id).await?;
        if material.wrapped != authenticated.wrapped || material.envelope != authenticated.envelope
        {
            return Err(Error::CorruptRecord);
        }
        delete_material(&mut tx, id).await?;
        sqlx::query("UPDATE platform_credentials SET revocation_generation=$2,material_generation=$3,updated_at=clock_timestamp() WHERE id=$1")
            .bind(id.as_str()).bind(generation(current.version.revocation_generation)?)
            .bind(generation(current.version.material_generation)?).execute(&mut *tx).await.map_err(database_error)?;
        insert_material(&mut tx, &current, material).await?;
        delete_attempt_material(&mut tx, attempt_id).await?;
        sqlx::query("UPDATE platform_credential_refresh_attempts SET state='committed',updated_at=clock_timestamp() WHERE credential_id=$1")
            .bind(id.as_str()).execute(&mut *tx).await.map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        identity.log_transition("committed", current.version);
        Ok(current.version)
    }

    /// Discover the current durable attempt without a caller-supplied UUID or
    /// any material/KEK access. The owner and credential fences match mutation
    /// lock order. This is not a general metadata-reader or send capability;
    /// terminal and hard-expired records remain discoverable for recovery.
    pub async fn current_oauth_refresh_attempt(
        &self,
        owner: &Owner,
        id: &CredentialId,
    ) -> Result<Option<OAuthRefreshAttemptInfo>, Error> {
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        check_owner(&mut *tx, owner, true).await?;
        load_record(&mut *tx, owner, id, true, self.catalog()).await?;
        let info = load_attempt(&mut tx, id)
            .await?
            .map(|attempt| attempt.info())
            .transpose()?;
        tx.commit().await.map_err(database_error)?;
        Ok(info)
    }

    /// Read material-free attempt state through the trusted authority. This
    /// query does not reconstruct a send permit or reopen a failed attempt.
    pub async fn oauth_refresh_state(
        &self,
        owner: &Owner,
        id: &CredentialId,
        expected: CredentialVersion,
        attempt_id: Uuid,
    ) -> Result<OAuthRefreshState, Error> {
        let identity = Identity::new(owner, id, expected, attempt_id)?;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        lock_record(self, &mut tx, &identity).await?;
        let state = exact_attempt(&mut tx, &identity).await?.state()?;
        tx.commit().await.map_err(database_error)?;
        Ok(state)
    }

    /// Cancel only a reservation which never crossed request-start admission.
    /// Late aborts cannot delete a started, staged, or published provider result.
    pub async fn cancel_oauth_refresh(
        &self,
        owner: &Owner,
        id: &CredentialId,
        expected: CredentialVersion,
        attempt_id: Uuid,
    ) -> Result<(), Error> {
        let identity = Identity::new(owner, id, expected, attempt_id)?;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, &identity).await?;
        let attempt = exact_attempt(&mut tx, &identity).await?;
        compare_version(&current, expected)?;
        match attempt.state()? {
            OAuthRefreshState::Cancelled => {}
            OAuthRefreshState::Reserved => {
                delete_attempt_material(&mut tx, attempt_id).await?;
                sqlx::query("UPDATE platform_credential_refresh_attempts SET state='cancelled',updated_at=clock_timestamp() WHERE credential_id=$1")
                    .bind(id.as_str()).execute(&mut *tx).await.map_err(database_error)?;
            }
            OAuthRefreshState::Started | OAuthRefreshState::Unknown => {
                return Err(Error::RefreshOutcomeUnknown);
            }
            _ => return Err(Error::StaleRefresh),
        }
        tx.commit().await.map_err(database_error)?;
        identity.log_transition("cancelled", expected);
        Ok(())
    }

    /// Fence the journal before a revoke reads the token it asks the provider
    /// to revoke (#4717). Only a never-started reservation is replaced: no
    /// provider request was sent for it, and its start is then refused. While
    /// the fence holds no refresh can begin, so the token read is the live
    /// one. The revoke's commit deletes the fence; a revoke that does not
    /// commit cancels it, and an unstarted reservation lapses in 60 s anyway.
    pub async fn fence_oauth_refresh_for_revocation(
        &self,
        owner: &Owner,
        id: &CredentialId,
        expected: CredentialVersion,
    ) -> Result<RevocationFence, Error> {
        let identity = Identity::new(owner, id, expected, Uuid::new_v4())?;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, &identity).await?;
        compare_version(&current, expected)?;
        // A fence that replaces a rate-limited attempt ends its wait early,
        // but keeps the mark: the next refresh is still the one retry.
        let mut after_rate_limit = false;
        if let Some(previous) = load_attempt(&mut tx, id).await? {
            after_rate_limit = match previous.state()? {
                OAuthRefreshState::Committed => false,
                OAuthRefreshState::RateLimited => true,
                _ => previous.after_rate_limit,
            };
            match previous.state()? {
                OAuthRefreshState::Reserved
                | OAuthRefreshState::Committed
                | OAuthRefreshState::Cancelled
                | OAuthRefreshState::RateLimited => {}
                OAuthRefreshState::Started
                | OAuthRefreshState::Staged
                | OAuthRefreshState::Unknown => {
                    tx.commit().await.map_err(database_error)?;
                    return Ok(RevocationFence::RotationPossible);
                }
            }
            delete_refresh_attempt(&mut tx, id).await?;
        }
        sqlx::query("INSERT INTO platform_credential_refresh_attempts \
            (credential_id,attempt_id,expected_revocation_generation,expected_material_generation,state,reserved_until,after_rate_limit) \
            VALUES ($1,$2,$3,$4,'reserved',clock_timestamp()+interval '60 seconds',$5)")
            .bind(id.as_str()).bind(identity.attempt_id)
            .bind(generation(expected.revocation_generation)?).bind(generation(expected.material_generation)?)
            .bind(after_rate_limit)
            .execute(&mut *tx).await.map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        Ok(RevocationFence::Fenced {
            attempt_id: identity.attempt_id,
        })
    }

    /// Within a revoke's transaction, once the credential's row is locked:
    /// whether `attempt_id`'s fence is still the journal's attempt (#4717).
    /// A fence that lapsed and was replaced no longer kept refreshes out
    /// since the revoke read the token, so the provider must not be asked.
    pub async fn holds_revocation_fence_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: &CredentialId,
        attempt_id: Uuid,
    ) -> Result<bool, Error> {
        Ok(match load_attempt(tx, id).await? {
            Some(attempt) => {
                attempt.attempt_id == attempt_id && attempt.state()? == OAuthRefreshState::Reserved
            }
            None => false,
        })
    }

    /// Close the exact started attempt as rate-limited for `wait_seconds`
    /// (within [`RATE_LIMIT_WAIT_SECONDS`]) after the provider answered 429
    /// with its whole response read (#4975). The credential and its material
    /// stay as they were. An attempt begun after a rate-limit wait is refused
    /// with `StaleRefresh`, and so is one no longer started: the caller then
    /// fails the attempt, which is terminal. The permit stays the caller's
    /// until that answer.
    pub async fn rate_limit_oauth_refresh(
        &self,
        started: &StartedOAuthRefresh,
        wait_seconds: u64,
    ) -> Result<(), Error> {
        if !RATE_LIMIT_WAIT_SECONDS.contains(&wait_seconds) {
            return Err(Error::InvalidInput);
        }
        let identity = &started.0.identity;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, identity).await?;
        compare_version(&current, identity.expected)?;
        let attempt = exact_attempt(&mut tx, identity).await?;
        if attempt.state()? != OAuthRefreshState::Started
            || attempt.after_rate_limit
            || current.metadata.status != CredentialStatus::Active
        {
            return Err(Error::StaleRefresh);
        }
        let changed = sqlx::query("UPDATE platform_credential_refresh_attempts SET state='rate_limited', \
            rate_limited_until=clock_timestamp()+($2::bigint * interval '1 second'),updated_at=clock_timestamp() \
            WHERE credential_id=$1 AND state='started' AND NOT after_rate_limit")
            .bind(identity.credential_id.as_str())
            .bind(i64::try_from(wait_seconds).map_err(|_| Error::InvalidInput)?)
            .execute(&mut *tx).await.map_err(database_error)?.rows_affected();
        if changed != 1 {
            return Err(Error::StaleRefresh);
        }
        delete_attempt_material(&mut tx, identity.attempt_id).await?;
        tx.commit().await.map_err(database_error)?;
        identity.log_transition("rate_limited", identity.expected);
        Ok(())
    }

    /// Close the exact started attempt as cancelled after the transport proved
    /// no request byte was written to the provider (#5290). The credential and
    /// its material stay as they were, so a later request may try the refresh
    /// again. Only the holder of the process-local `StartedOAuthRefresh`
    /// send-owner permit may call this; another replica with only `attempt_id`
    /// still cannot cancel a started attempt through `cancel_oauth_refresh`.
    pub async fn abort_not_sent_oauth_refresh(
        &self,
        started: StartedOAuthRefresh,
    ) -> Result<(), Error> {
        let identity = &started.0.identity;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, identity).await?;
        compare_version(&current, identity.expected)?;
        let attempt = exact_attempt(&mut tx, identity).await?;
        match attempt.state()? {
            OAuthRefreshState::Cancelled => {}
            OAuthRefreshState::Started if current.metadata.status == CredentialStatus::Active => {
                delete_attempt_material(&mut tx, identity.attempt_id).await?;
                let changed = sqlx::query(
                    "UPDATE platform_credential_refresh_attempts SET state='cancelled',updated_at=clock_timestamp() \
                     WHERE credential_id=$1 AND state='started'",
                )
                .bind(identity.credential_id.as_str())
                .execute(&mut *tx)
                .await
                .map_err(database_error)?
                .rows_affected();
                if changed != 1 {
                    return Err(Error::StaleRefresh);
                }
            }
            _ => return Err(Error::StaleRefresh),
        }
        tx.commit().await.map_err(database_error)?;
        identity.log_transition("not_sent", identity.expected);
        Ok(())
    }

    /// Consume the exact process-local send-owner permit after an unsuccessful
    /// or ambiguous exchange with no durable result. Unlike another replica,
    /// this caller need not wait for the execution deadline. A lost database
    /// acknowledgement never reconstructs the permit: discover the attempt and
    /// use deadline-gated abandonment if it is still Started.
    pub async fn fail_oauth_refresh(&self, started: StartedOAuthRefresh) -> Result<(), Error> {
        self.fail_oauth_refresh_identity(&started.0.identity, false)
            .await
    }

    /// Fail closed on a Started attempt only after its durable database-clock
    /// execution deadline. Expiry is an abandonment fence, not proof of process
    /// death or permission to repeat the provider request. A concurrent stage
    /// wins permanently once durable; it must be promoted, never discarded.
    /// Exact Unknown acknowledgements are idempotent. Hard credential expiry
    /// does not prevent closing an unknown outcome; explicit owner replacement
    /// is required before further brokerage.
    pub async fn fail_abandoned_oauth_refresh(
        &self,
        owner: &Owner,
        id: &CredentialId,
        expected: CredentialVersion,
        attempt_id: Uuid,
    ) -> Result<(), Error> {
        let identity = Identity::new(owner, id, expected, attempt_id)?;
        self.fail_oauth_refresh_identity(&identity, true).await
    }

    async fn fail_oauth_refresh_identity(
        &self,
        identity: &Identity,
        require_expired: bool,
    ) -> Result<(), Error> {
        let id = &identity.credential_id;
        let expected = identity.expected;
        let attempt_id = identity.attempt_id;
        let mut tx = self.pool().begin().await.map_err(database_error)?;
        let current = lock_record(self, &mut tx, identity).await?;
        let attempt = exact_attempt(&mut tx, identity).await?;
        if attempt.state()? == OAuthRefreshState::Unknown {
            if current.version != expected.revoked()?
                || current.metadata.status != CredentialStatus::RefreshFailed
            {
                return Err(Error::StaleVersion);
            }
        } else {
            compare_version(&current, expected)?;
            if attempt.state()? != OAuthRefreshState::Started
                || current.metadata.status != CredentialStatus::Active
            {
                return Err(Error::StaleRefresh);
            }
            if require_expired && attempt.execution_live {
                return Err(Error::RefreshInProgress);
            }
            let changed = sqlx::query("UPDATE platform_credential_refresh_attempts SET state='unknown',updated_at=clock_timestamp() \
                WHERE credential_id=$1 AND state='started' AND (NOT $2::boolean OR started_until<=clock_timestamp())")
                .bind(id.as_str()).bind(require_expired)
                .execute(&mut *tx).await.map_err(database_error)?.rows_affected();
            if changed != 1 {
                return Err(Error::RefreshInProgress);
            }
            delete_material(&mut tx, id).await?;
            delete_attempt_material(&mut tx, attempt_id).await?;
            sqlx::query("UPDATE platform_credentials SET status='refresh_failed',revocation_generation=$2,updated_at=clock_timestamp() WHERE id=$1")
                .bind(id.as_str()).bind(generation(expected.revoked()?.revocation_generation)?)
                .execute(&mut *tx).await.map_err(database_error)?;
            tx.commit().await.map_err(database_error)?;
            let outcome = if require_expired {
                "abandoned"
            } else {
                "failed"
            };
            identity.log_transition(outcome, expected.revoked()?);
            return Ok(());
        }
        tx.commit().await.map_err(database_error)?;
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct KeepAliveRow {
    id: String,
    user_id: Option<String>,
    organization_id: Option<String>,
    provider: String,
    authentication_kind: String,
    revocation_generation: i64,
    material_generation: i64,
}

impl KeepAliveRow {
    fn candidate(self) -> Result<OAuthKeepAliveCandidate, Error> {
        let owner = match (self.user_id, self.organization_id) {
            (Some(id), None) => Owner::User(OwnerId::parse(id).map_err(|_| Error::CorruptRecord)?),
            (None, Some(id)) => {
                Owner::Organization(OwnerId::parse(id).map_err(|_| Error::CorruptRecord)?)
            }
            _ => return Err(Error::CorruptRecord),
        };
        let version = CredentialVersion {
            revocation_generation: u64::try_from(self.revocation_generation)
                .map_err(|_| Error::CorruptRecord)?,
            material_generation: u64::try_from(self.material_generation)
                .map_err(|_| Error::CorruptRecord)?,
        };
        version.replaced().map_err(|_| Error::CorruptRecord)?;
        Ok(OAuthKeepAliveCandidate {
            owner,
            id: CredentialId::parse(self.id).map_err(|_| Error::CorruptRecord)?,
            provider: ProviderId::parse(self.provider).map_err(|_| Error::CorruptRecord)?,
            authentication_kind: crate::model::parse_auth_kind(&self.authentication_kind)?,
            version,
        })
    }
}

#[derive(sqlx::FromRow)]
struct AttemptRow {
    attempt_id: Uuid,
    expected_revocation_generation: i64,
    expected_material_generation: i64,
    state: String,
    reservation_live: bool,
    execution_live: bool,
    rate_limit_seconds_left: Option<i64>,
    after_rate_limit: bool,
}

impl AttemptRow {
    fn state(&self) -> Result<OAuthRefreshState, Error> {
        OAuthRefreshState::parse(&self.state)
    }

    fn info(&self) -> Result<OAuthRefreshAttemptInfo, Error> {
        let expected = CredentialVersion {
            revocation_generation: self
                .expected_revocation_generation
                .try_into()
                .map_err(|_| Error::CorruptRecord)?,
            material_generation: self
                .expected_material_generation
                .try_into()
                .map_err(|_| Error::CorruptRecord)?,
        };
        expected.replaced().map_err(|_| Error::CorruptRecord)?;
        if self.attempt_id.is_nil() {
            return Err(Error::CorruptRecord);
        }
        Ok(OAuthRefreshAttemptInfo {
            attempt_id: self.attempt_id,
            expected,
            state: self.state()?,
            reservation_live: self.reservation_live,
            execution_live: self.execution_live,
        })
    }
}

async fn lock_record(
    store: &PlatformCredentialStore,
    tx: &mut Transaction<'_, Postgres>,
    identity: &Identity,
) -> Result<CredentialRecord, Error> {
    check_owner(&mut **tx, &identity.owner, true).await?;
    load_record(
        &mut **tx,
        &identity.owner,
        &identity.credential_id,
        true,
        store.catalog(),
    )
    .await
}

async fn load_attempt(
    tx: &mut Transaction<'_, Postgres>,
    id: &CredentialId,
) -> Result<Option<AttemptRow>, Error> {
    sqlx::query_as(
        "SELECT attempt_id,expected_revocation_generation,expected_material_generation,state, \
        state='reserved' AND reserved_until>clock_timestamp() AS reservation_live, \
        state='started' AND COALESCE(started_until>clock_timestamp(),false) AS execution_live, \
        CEIL(EXTRACT(EPOCH FROM rate_limited_until-clock_timestamp()))::bigint AS rate_limit_seconds_left, \
        after_rate_limit \
        FROM platform_credential_refresh_attempts WHERE credential_id=$1 FOR UPDATE",
    )
    .bind(id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)
}

async fn exact_attempt(
    tx: &mut Transaction<'_, Postgres>,
    identity: &Identity,
) -> Result<AttemptRow, Error> {
    let attempt = load_attempt(tx, &identity.credential_id)
        .await?
        .ok_or(Error::StaleRefresh)?;
    if attempt.attempt_id != identity.attempt_id
        || attempt.expected_revocation_generation
            != generation(identity.expected.revocation_generation)?
        || attempt.expected_material_generation
            != generation(identity.expected.material_generation)?
    {
        return Err(Error::StaleRefresh);
    }
    Ok(attempt)
}

async fn load_staged(
    store: &PlatformCredentialStore,
    tx: &mut Transaction<'_, Postgres>,
    attempt_id: Uuid,
) -> Result<PreparedMaterial, Error> {
    let row: MaterialRow = sqlx::query_as("SELECT kek_provider,key_name,key_version,wrapped_dek,wrapped_format,ciphertext,nonce,format \
        FROM platform_credential_refresh_material WHERE attempt_id=$1 AND ciphertext IS NOT NULL AND nonce IS NOT NULL AND format IS NOT NULL FOR UPDATE")
        .bind(attempt_id).fetch_optional(&mut **tx).await.map_err(database_error)?.ok_or(Error::CorruptRecord)?;
    row.prepared(store.provider().kind())
}

async fn delete_attempt_material(
    tx: &mut Transaction<'_, Postgres>,
    attempt_id: Uuid,
) -> Result<(), Error> {
    sqlx::query("DELETE FROM platform_credential_refresh_material WHERE attempt_id=$1")
        .bind(attempt_id)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
    Ok(())
}

pub(crate) async fn delete_refresh_attempt(
    tx: &mut Transaction<'_, Postgres>,
    id: &CredentialId,
) -> Result<(), Error> {
    sqlx::query("DELETE FROM platform_credential_refresh_attempts WHERE credential_id=$1")
        .bind(id.as_str())
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
    Ok(())
}

/// Caller holds owner SHARE then credential UPDATE. An expired, never-started
/// reservation can be superseded; a started operation cannot be stolen.
pub(crate) async fn fence_refresh_mutation(
    tx: &mut Transaction<'_, Postgres>,
    id: &CredentialId,
) -> Result<(), Error> {
    if let Some(attempt) = load_attempt(tx, id).await? {
        match attempt.state()? {
            OAuthRefreshState::Reserved if !attempt.reservation_live => {}
            OAuthRefreshState::Committed
            | OAuthRefreshState::Cancelled
            | OAuthRefreshState::RateLimited
            | OAuthRefreshState::Unknown => {}
            _ => return Err(Error::RefreshInProgress),
        }
        delete_refresh_attempt(tx, id).await?;
    }
    Ok(())
}
