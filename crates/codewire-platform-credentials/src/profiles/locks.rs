//! Owner-scope lock and default-profile lookup helpers for access profiles.

use super::*;

pub(super) async fn load_default(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    for_update: bool,
) -> Result<Option<AccessProfileId>, Error> {
    let Owner::User(user) = owner else {
        return Ok(None);
    };
    let sql = if for_update {
        "SELECT profile_id FROM platform_access_profile_defaults WHERE user_id=$1 FOR UPDATE"
    } else {
        "SELECT profile_id FROM platform_access_profile_defaults WHERE user_id=$1"
    };
    sqlx::query_scalar::<_, String>(sql)
        .bind(user.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?
        .map(|id| AccessProfileId::parse(id).map_err(|_| Error::CorruptRecord))
        .transpose()
}

pub(super) async fn lock_owner(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
) -> Result<(), Error> {
    let kind = match owner {
        Owner::User(_) => "user",
        Owner::Organization(_) => "organization",
    };
    call_lock_owner(tx, kind, owner).await
}

/// Lock `owner` (`FOR SHARE`) and acquire the owner-scoped profile-creation
/// advisory lock shared with `*:delete_profiles` so a concurrent credential
/// deletion cannot miss a newly inserted profile and deadlock (`40P01`) when
/// locking profiles after locking the credential row (#7263).
pub(super) async fn lock_owner_for_profile_create(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
) -> Result<(), Error> {
    let kind = match owner {
        Owner::User(_) => "user:create_profile",
        Owner::Organization(_) => "organization:create_profile",
    };
    call_lock_owner(tx, kind, owner).await
}

async fn call_lock_owner(
    tx: &mut Transaction<'_, Postgres>,
    mode: &str,
    owner: &Owner,
) -> Result<(), Error> {
    let found: bool =
        sqlx::query_scalar("SELECT public.codewire_platform_lock_owner($1::text,$2::text)")
            .bind(mode)
            .bind(owner.id().as_str())
            .fetch_one(&mut **tx)
            .await
            .map_err(database_error)?;
    if found { Ok(()) } else { Err(Error::NotFound) }
}
