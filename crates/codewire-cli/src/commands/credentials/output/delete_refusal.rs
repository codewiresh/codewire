//! Delete confirmation questions and failure messages shared between local and
//! cloud `cw credentials delete` (#4717 C6, #6128, #6211, #7263, #7819).

/// The question before `delete`, the same in both placements: an active
/// credential is revoked first (#4717 C6) and profiles currently selecting it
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
