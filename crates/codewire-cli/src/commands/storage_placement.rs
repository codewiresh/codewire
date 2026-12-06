use super::guided::{self, Choice};
use super::{Globals, NOT_SIGNED_IN_NEXT, OsEnv, OutputFormat, ResolvePaths, resolve_platform};
use codewire_protected_store::ProtectedStoreBackend;

pub(crate) use codewire_project::StoragePlacement;

pub(crate) const LOCAL_STORE_DETAIL: &str = "for local VMs on this machine";
pub(crate) const CLOUD_STORE_LABEL: &str = "In your Codewire account";
pub(crate) const CLOUD_STORE_DETAIL: &str = "for cloud sandboxes, and local VMs when signed in";

/// Whether the user's Codewire account store can be used right now.
#[derive(Debug)]
pub(crate) enum CloudAvailability {
    SignedIn,
    SignedOut(anyhow::Error),
    Unavailable(String),
}

/// A management command's explicit store constrains a qualified reference; it
/// never permits fallback to another origin or changes execution placement.
pub(crate) fn require_reference_placement<'a>(
    reference: codewire_project::StorageReference<'a>,
    placement: StoragePlacement,
) -> anyhow::Result<&'a str> {
    anyhow::ensure!(
        reference.placement.is_none_or(|origin| origin == placement),
        "source origin conflicts with the explicitly selected storage placement"
    );
    Ok(reference.selector)
}

/// Storage is selected independently of the current execution environment.
/// Resolve it before connecting to an authority or reading protected material.
pub(crate) fn resolve_storage_placement(
    local: bool,
    platform: bool,
    json_output: bool,
) -> anyhow::Result<StoragePlacement> {
    resolve_with_title(
        local,
        platform,
        json_output,
        "Where should Codewire store these secrets?",
    )
}

pub(crate) fn resolve_credential_storage_placement(
    local: bool,
    platform: bool,
    json_output: bool,
) -> anyhow::Result<StoragePlacement> {
    resolve_with_title(
        local,
        platform,
        json_output,
        "Where should Codewire store this credential?",
    )
}

/// Storage selection for `cw credentials`: never offers a store that will fail
/// now (for example, the account store while signed out). With one working
/// choice, takes it and announces it (approved screen 2, #4937).
pub(crate) fn resolve_credential_storage_placement_for(
    globals: &Globals,
    local: bool,
    platform: bool,
    json_output: bool,
    cloud_only: bool,
) -> anyhow::Result<StoragePlacement> {
    let output = if json_output {
        OutputFormat::Json
    } else {
        OutputFormat::Text
    };
    select_storage_placement(local, platform, guided::available(output), || {
        let local_available = if cloud_only {
            Err("this credential is stored in your Codewire account".to_owned())
        } else {
            local_store_availability()
        };
        let cloud_available = cloud_availability(globals);
        select_available_storage(
            local_available,
            cloud_available,
            cloud_only,
            || {
                let choices = available_store_choices();
                guided::choose("Where should Codewire store this credential?", &choices)
            },
            guided::completed,
        )
    })
}

fn local_store_availability() -> Result<(), String> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err("credentials on this computer work only on Linux and macOS".to_owned());
    }
    ResolvePaths::from_env(&OsEnv)
        .map_err(anyhow::Error::from)
        .and_then(|paths| {
            super::credential_input::configured_local_credential_store(&paths.mesh_data_dir)
        })
        .map(|_| ())
        .map_err(|error| error.to_string())
}

pub(crate) fn cloud_availability(globals: &Globals) -> CloudAvailability {
    let paths = match ResolvePaths::from_env(&OsEnv) {
        Ok(paths) => paths,
        Err(error) => return CloudAvailability::Unavailable(error.to_string()),
    };
    match resolve_platform(globals, &paths, &OsEnv) {
        Ok(_) => CloudAvailability::SignedIn,
        Err(error) if super::inventory::signed_out(&error) => CloudAvailability::SignedOut(error),
        Err(error) => CloudAvailability::Unavailable(error.to_string()),
    }
}

fn available_store_choices() -> Vec<Choice> {
    vec![
        Choice::new(local_label(), LOCAL_STORE_DETAIL),
        Choice::new(CLOUD_STORE_LABEL, CLOUD_STORE_DETAIL),
    ]
}

fn select_available_storage(
    local_available: Result<(), String>,
    cloud_available: CloudAvailability,
    cloud_only: bool,
    prompt: impl FnOnce() -> anyhow::Result<usize>,
    announce: impl FnOnce(&str, &str),
) -> anyhow::Result<StoragePlacement> {
    match (local_available, cloud_available) {
        (Ok(()), CloudAvailability::SignedIn) => {
            if prompt()? == 0 {
                Ok(StoragePlacement::Local)
            } else {
                Ok(StoragePlacement::Platform)
            }
        }
        (Ok(()), CloudAvailability::SignedOut(_) | CloudAvailability::Unavailable(_)) => {
            announce(local_label(), LOCAL_STORE_DETAIL);
            Ok(StoragePlacement::Local)
        }
        (Err(_), CloudAvailability::SignedIn) => {
            announce(CLOUD_STORE_LABEL, CLOUD_STORE_DETAIL);
            Ok(StoragePlacement::Platform)
        }
        (Err(local_error), CloudAvailability::SignedOut(error)) => {
            if cloud_only || !cfg!(any(target_os = "linux", target_os = "macos")) {
                return Err(super::credential_input::signed_out_write_error(error));
            }
            if super::inventory::cloud_not_configured(&error) == super::NOT_SIGNED_IN {
                Err(crate::error_report::with_next_step(
                    anyhow::anyhow!(
                        "not signed in, and credentials on this computer are unavailable: {local_error}"
                    ),
                    NOT_SIGNED_IN_NEXT,
                ))
            } else {
                Err(error)
            }
        }
        (Err(local_error), CloudAvailability::Unavailable(cloud_error)) => {
            anyhow::bail!(
                "no credential store is available (on this computer: {local_error}; in your Codewire account: {cloud_error})"
            )
        }
    }
}

fn resolve_with_title(
    local: bool,
    platform: bool,
    json_output: bool,
    title: &str,
) -> anyhow::Result<StoragePlacement> {
    let output = if json_output {
        OutputFormat::Json
    } else {
        OutputFormat::Text
    };
    select_storage_placement(local, platform, guided::available(output), || {
        let backend = ResolvePaths::from_env(&OsEnv)
            .map_err(anyhow::Error::from)
            .and_then(|paths| {
                super::credential_input::configured_local_credential_store(&paths.mesh_data_dir)
            })
            .map_err(|error| error.to_string());
        if backend.is_err() {
            guided::completed(CLOUD_STORE_LABEL, CLOUD_STORE_DETAIL);
            return Ok(StoragePlacement::Platform);
        }
        let choices = storage_choices(backend.as_ref().copied());
        selected_storage(guided::choose(title, &choices)?, backend)
    })
}

fn select_storage_placement(
    local: bool,
    platform: bool,
    interactive: bool,
    prompt: impl FnOnce() -> anyhow::Result<StoragePlacement>,
) -> anyhow::Result<StoragePlacement> {
    match (local, platform) {
        (true, false) => Ok(StoragePlacement::Local),
        (false, true) => Ok(StoragePlacement::Platform),
        (true, true) => {
            anyhow::bail!("storage placement must be exactly one of --local or --cloud")
        }
        (false, false) if interactive => prompt(),
        (false, false) => anyhow::bail!(
            "storage placement is required: pass --local or --cloud (noninteractive and JSON commands never prompt)"
        ),
    }
}

fn selected_storage(
    index: usize,
    backend: Result<ProtectedStoreBackend, String>,
) -> anyhow::Result<StoragePlacement> {
    if index == 0 {
        backend.map_err(anyhow::Error::msg)?;
        Ok(StoragePlacement::Local)
    } else {
        Ok(StoragePlacement::Platform)
    }
}

/// Each store a list reads (#4594): this computer's, where local storage
/// runs here, then the account's.
pub(crate) fn list_placements() -> Vec<StoragePlacement> {
    let mut stores = Vec::new();
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        stores.push(StoragePlacement::Local);
    }
    stores.push(StoragePlacement::Platform);
    stores
}

fn storage_choices(backend: Result<ProtectedStoreBackend, &String>) -> Vec<Choice> {
    vec![
        Choice::new(
            local_label(),
            match backend {
                Ok(_) => LOCAL_STORE_DETAIL.to_owned(),
                Err(error) => format!("Unavailable: {error}"),
            },
        ),
        Choice::new(CLOUD_STORE_LABEL, CLOUD_STORE_DETAIL),
    ]
}

pub(crate) fn local_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "On this Mac"
    } else {
        "On this computer"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_placement_never_prompts_and_conflicts_fail_before_input() {
        for interactive in [false, true] {
            for (local, platform, expected) in [
                (true, false, Some(StoragePlacement::Local)),
                (false, true, Some(StoragePlacement::Platform)),
                (true, true, None),
            ] {
                assert_eq!(
                    select_storage_placement(local, platform, interactive, || panic!(
                        "must not prompt"
                    ))
                    .ok(),
                    expected
                );
            }
        }
    }

    #[test]
    fn noninteractive_placement_never_consumes_piped_material() {
        let error = select_storage_placement(false, false, false, || panic!("must not read input"))
            .unwrap_err();
        assert!(error.to_string().contains("--local or --cloud"));
    }

    #[test]
    fn unavailable_local_backend_does_not_block_cloud_selection() {
        let error = "local keyring unavailable".to_owned();
        let choices = storage_choices(Err(&error));
        assert_eq!(
            choices[1],
            Choice::new(CLOUD_STORE_LABEL, CLOUD_STORE_DETAIL)
        );
        assert_eq!(
            selected_storage(1, Err(error.clone())).unwrap(),
            StoragePlacement::Platform
        );
        assert!(selected_storage(0, Err(error)).is_err());
    }

    #[test]
    fn store_choices_explain_what_both_stores_are_for() {
        let choices = available_store_choices();
        assert_eq!(
            choices,
            vec![
                Choice::new(local_label(), "for local VMs on this machine"),
                Choice::new(
                    "In your Codewire account",
                    "for cloud sandboxes, and local VMs when signed in",
                ),
            ]
        );
    }

    #[test]
    fn signed_out_store_picker_takes_local_without_offering_account() {
        let mut announced = None;
        let signed_out = crate::config::ConfigError::NoPlatformServer { cause: None };
        let chosen = select_available_storage(
            Ok(()),
            CloudAvailability::SignedOut(signed_out.into()),
            false,
            || panic!("must not prompt when only one store can succeed"),
            |label, detail| announced = Some((label.to_owned(), detail.to_owned())),
        )
        .unwrap();
        assert_eq!(chosen, StoragePlacement::Local);
        assert_eq!(
            announced,
            Some((
                local_label().to_owned(),
                "for local VMs on this machine".to_owned(),
            ))
        );
    }

    #[test]
    fn unavailable_local_and_signed_in_takes_account_without_prompting() {
        let mut announced = None;
        let chosen = select_available_storage(
            Err("keyring unavailable".to_owned()),
            CloudAvailability::SignedIn,
            false,
            || panic!("must not prompt when only cloud can succeed"),
            |label, detail| announced = Some((label.to_owned(), detail.to_owned())),
        )
        .unwrap();
        assert_eq!(chosen, StoragePlacement::Platform);
        assert_eq!(
            announced,
            Some((
                "In your Codewire account".to_owned(),
                "for cloud sandboxes, and local VMs when signed in".to_owned(),
            ))
        );
    }

    #[test]
    fn signed_in_and_local_available_prompts_with_both_descriptions() {
        let mut prompted = false;
        let chosen = select_available_storage(
            Ok(()),
            CloudAvailability::SignedIn,
            false,
            || {
                prompted = true;
                Ok(1)
            },
            |_, _| panic!("must not auto-announce when prompting"),
        )
        .unwrap();
        assert!(prompted);
        assert_eq!(chosen, StoragePlacement::Platform);
    }

    #[test]
    fn signed_out_cloud_only_fails_with_not_signed_in_and_login_next_step() {
        let signed_out = crate::config::ConfigError::NoPlatformServer { cause: None };
        let err = select_available_storage(
            Err("this credential is stored in your Codewire account".to_owned()),
            CloudAvailability::SignedOut(signed_out.into()),
            true,
            || panic!("must not prompt"),
            |_, _| panic!("must not announce"),
        )
        .unwrap_err();
        assert_eq!(
            crate::error_report::render(
                &err,
                crate::output::Style::new(false, crate::output::Charset::Unicode),
            ),
            "✗ Not signed in\n→ cw login\n"
        );
    }
}
