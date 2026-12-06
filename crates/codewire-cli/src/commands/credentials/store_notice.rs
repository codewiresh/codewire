//! What `cw credentials --local` says about where a root keeps its
//! credentials (#5255, `docs/dev/SECRETS-AND-CREDENTIALS.md` "Linux file
//! store"): a file store is named as not encrypted by cw, and on Linux a root
//! that isn't the account's own is warned before it writes to the desktop
//! keyring.

use std::path::Path;

#[cfg(target_os = "linux")]
use codewire_local_credentials::AuthorityInfo;
use codewire_local_credentials::{FILE_STORE_DIRECTORY, LocalCredentialClient};
#[cfg(target_os = "linux")]
use codewire_protected_store::{ProtectedStoreBackend, ProtectedStorePersistence};

#[cfg(target_os = "linux")]
use super::super::{CredentialsCommand, credential_input::CredentialOperation};

/// Said after a local listing whose store is the file store.
pub(super) fn file_store_line(root: &Path) -> String {
    format!(
        "Store: files in {}, not encrypted by cw (protected by file permissions and your disk encryption)",
        root.join(FILE_STORE_DIRECTORY).display()
    )
}

/// Said before a local write that goes to the session keyring from a root
/// that isn't the account's own: a scratch `HOME` doesn't keep it out of the
/// keyring.
#[cfg(target_os = "linux")]
pub(super) fn keyring_warning(
    root: &Path,
    backend: ProtectedStoreBackend,
    account_home: &Path,
) -> Option<String> {
    (backend == ProtectedStoreBackend::SecretService
        && !crate::config::account::is_own_codewire_path(root, account_home, "credentials-v1"))
    .then(|| {
        format!(
            "Saving to your desktop keyring (Secret Service), not inside {}. Set local_credential_store = \"file\" to keep this root's credentials with it.",
            root.display()
        )
    })
}

/// Whether the operation stores new credential material.
#[cfg(target_os = "linux")]
pub(super) fn writes_material(operation: &CredentialOperation) -> bool {
    match operation {
        CredentialOperation::GenerateIntoProfile(..) => true,
        CredentialOperation::Credential(command) => matches!(
            command.as_ref(),
            CredentialsCommand::Connect(_)
                | CredentialsCommand::Add(_)
                | CredentialsCommand::Generate(_)
                | CredentialsCommand::Rotate(_)
        ),
        CredentialOperation::Profile(_) => false,
    }
}

/// The backend a Linux authority writes to: its reported store, or Secret
/// Service for an older OS-backed authority that predates the report.
#[cfg(target_os = "linux")]
fn effective_linux_backend(info: &AuthorityInfo) -> Option<ProtectedStoreBackend> {
    match &info.protected_store {
        Some(store) => Some(store.backend),
        None if info.protected_store_persistence == ProtectedStorePersistence::OperatingSystem => {
            Some(ProtectedStoreBackend::SecretService)
        }
        None => None,
    }
}

/// One stderr line before a scratch root writes to the desktop keyring
/// (#5255). A root, store or home that can't be read says nothing; no-op off
/// Linux.
pub(super) fn warn_before_keyring_write(client: &LocalCredentialClient) {
    let _ = client;
    #[cfg(target_os = "linux")]
    {
        let Some(backend) = effective_linux_backend(&client.info()) else {
            return;
        };
        let (Ok(root), Ok(home)) = (
            super::super::local_credential_root(&crate::config::OsEnv),
            crate::config::account::home_directory(),
        ) else {
            return;
        };
        if let Some(warning) = keyring_warning(&root, backend, &home) {
            eprintln!("{warning}");
        }
    }
}

#[cfg(test)]
mod tests;
