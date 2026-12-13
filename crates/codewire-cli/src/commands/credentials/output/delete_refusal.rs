//! Delete confirmation questions and in-use refusals shared between local and
//! cloud `cw credentials delete` (#4717 C6, #6128, #6211, #7263).

/// Whether a bound local VM or hosted Sandbox holds a credential through a
/// profile whose current revision still selects it (`Current`) or only through
/// an earlier revision that the profile has already moved past (`Earlier`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::commands) enum BoundRevision {
    /// The profile's current revision still selects the credential, so
    /// `cw update NAME --profile PREFIX:PROFILE` alone would not free it.
    Current,
    /// The profile's current revision no longer selects the credential, so
    /// `cw update NAME --profile PREFIX:PROFILE` moves the VM/Sandbox off it.
    Earlier,
}

/// One bound local VM or hosted Sandbox holding a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::commands) struct BoundHolder {
    pub(in crate::commands) environment: String,
    pub(in crate::commands) profile: String,
    pub(in crate::commands) revision: BoundRevision,
}

/// The question before `delete`, the same in both placements: an active
/// credential is revoked first (#4717 C6) and unbound profiles selecting it
/// are detached automatically (#7263).
#[cfg(test)]
pub(in crate::commands) fn delete_question(
    placement: &str,
    name: &str,
    active: bool,
    profiles: &[String],
) -> String {
    delete_question_on(placement, name, active, profiles, None)
}

pub(in crate::commands) fn delete_question_on(
    placement: &str,
    name: &str,
    active: bool,
    profiles: &[String],
    server: Option<&str>,
) -> String {
    let on_server = server
        .map(|server| format!(" on {server}"))
        .unwrap_or_default();
    let base = if active {
        format!("Revoke and delete {placement} credential {name:?}{on_server}?")
    } else {
        format!("Delete {placement} credential {name:?}{on_server}?")
    };
    match profiles {
        [] => base,
        [only] => format!("{base} It will also be removed from profile {only:?}."),
        many => {
            let joined = many
                .iter()
                .map(|profile| format!("{profile:?}"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{base} It will also be removed from profiles {joined}.")
        }
    }
}

/// `delete` of a credential local VMs or cloud Sandboxes still use: each is
/// bound to a profile revision (current or earlier) that selects it, so
/// deleting is refused until the VM/Sandbox moves on or is removed (#6128,
/// #6211, #7263).
pub(in crate::commands) fn held_by_vms(
    placement: &str,
    name: &str,
    holders: &[BoundHolder],
) -> String {
    let mut profiles: Vec<&str> = holders
        .iter()
        .map(|holder| holder.profile.as_str())
        .collect();
    profiles.sort_unstable();
    profiles.dedup();
    let names: Vec<&str> = holders
        .iter()
        .map(|holder| holder.environment.as_str())
        .collect();
    let (one, several, prefix) = if placement == "local" {
        ("local VM", "local VMs", "local")
    } else {
        ("Sandbox", "Sandboxes", "platform")
    };
    let (noun, which, vm) = match names.as_slice() {
        [only] => (one, "it", *only),
        _ => (several, "each", "NAME"),
    };
    let (profile_phrase, profile) = match profiles.as_slice() {
        [only] => (format!("profile {only:?}"), *only),
        _ => (
            format!(
                "profiles {}",
                profiles
                    .iter()
                    .map(|profile| format!("{profile:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "PROFILE",
        ),
    };
    let has_current = holders
        .iter()
        .any(|holder| holder.revision == BoundRevision::Current);
    let has_earlier = holders
        .iter()
        .any(|holder| holder.revision == BoundRevision::Earlier);
    match (has_current, has_earlier) {
        (false, true) => format!(
            "{placement} credential {name:?} is still used by {noun} {} (earlier revision of {profile_phrase}); update {which} with `cw update {vm} --profile {prefix}:{profile}` or remove {which} with `cw rm {vm}`",
            names.join(", ")
        ),
        (true, false) => format!(
            "{placement} credential {name:?} is still used by {noun} {} ({profile_phrase}); remove it from {profile_phrase}, move {which} to another profile with `cw update {vm} --profile {prefix}:OTHER_PROFILE`, or remove {which} with `cw rm {vm}`",
            names.join(", ")
        ),
        _ => format!(
            "{placement} credential {name:?} is still used by {noun} {} ({profile_phrase}); remove it from any current profile that still selects it, update {which} to a profile revision without it, or remove {which} with `cw rm {vm}`",
            names.join(", ")
        ),
    }
}

/// A `delete` the service refused because a bound Sandbox or local VM still
/// uses the credential that the check before it did not find, such as a
/// Sandbox in an organization this account can't list (#6211, #7263).
/// Nothing changed.
pub(in crate::commands) fn still_in_use(placement: &str, name: &str) -> String {
    let holder = if placement == "local" {
        "a local VM"
    } else {
        "a Sandbox"
    };
    format!(
        "{placement} credential {name:?} was not deleted: {holder} still uses it, and it was not revoked; update or remove it, then delete the credential again"
    )
}

/// Refusal when a cloud server predates one-step `revoke_first` and rejects
/// deleting an active credential: nothing was revoked or deleted (#6233).
pub(in crate::commands) fn server_too_old(name: &str) -> String {
    format!(
        "cloud credential {name:?} was not deleted: this server is too old to revoke and delete an active credential in one step, and it was not revoked"
    )
}

/// `delete` whose revoke succeeded and whose delete failed or may not
/// have reached the store: running `delete` again finishes it either way.
/// The command names it as `PROVIDER/NAME`, which another provider's
/// credential of the same name can't make ambiguous (#4928).
pub(in crate::commands) fn revoked_not_deleted(
    placement: &str,
    provider: &str,
    name: &str,
) -> String {
    let again = crate::commands::platform_commands::shell_word(&format!("{provider}/{name}"));
    format!(
        "{placement} credential {name:?} was revoked, but may not have been deleted; run `cw credentials --{placement} delete {again}` again"
    )
}

/// A local `delete` that revoked the credential and moved it out of the
/// listing, then failed to remove its stored copy: the local credential
/// store finishes that when it next starts (#6128).
pub(in crate::commands) fn revoked_pending_removal(name: &str) -> String {
    format!(
        "local credential {name:?} was revoked and is no longer listed, but its stored copy may not have been removed yet; the local credential store removes it when it next starts"
    )
}
