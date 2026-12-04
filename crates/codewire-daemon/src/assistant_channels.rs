//! Conditional in-Sandbox helper CLIs (`cw-gmail`, `cw-slack`, `cw-messaging`)
//! and matching agent `SKILL.md` files (#6875).

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//!
//! Materializes each channel's CLI under `$HOME/.local/bin/` (mode `0755`) and
//! `SKILL.md` under `$HOME/.claude/skills/codewire-<channel>/SKILL.md` and
//! `$HOME/.agents/skills/codewire-<channel>/SKILL.md` (mode `0644`) **only**
//! when the corresponding [`ManagedCredentialClient`] is attached to the
//! Sandbox. When a channel credential is absent or detached on live hot-sync,
//! only Codewire's managed files are removed; user-owned files are untouched
//! and symlinks are never followed.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use codewire_access::{ManagedCredentialClient, ManagedCredentialClients};

use crate::private_files::{FileOwner, write_atomically};

const CW_GMAIL_SCRIPT: &str = include_str!("assistant_channels/assets/cw-gmail");
const CW_GDRIVE_SCRIPT: &str = include_str!("assistant_channels/assets/cw-gdrive");
const CW_SLACK_SCRIPT: &str = include_str!("assistant_channels/assets/cw-slack");
const CW_MESSAGING_SCRIPT: &str = include_str!("assistant_channels/assets/cw-messaging");
const CW_NOTION_SCRIPT: &str = include_str!("assistant_channels/assets/cw-notion");

const GMAIL_SKILL: &str = include_str!("assistant_channels/assets/gmail-SKILL.md");
const SLACK_SKILL: &str = include_str!("assistant_channels/assets/slack-SKILL.md");
const MESSAGING_SKILL: &str = include_str!("assistant_channels/assets/messaging-SKILL.md");
const NOTION_SKILL: &str = include_str!("assistant_channels/assets/notion-SKILL.md");

const SKILL_ROOTS: &[&str] = &[".claude/skills", ".agents/skills"];

struct ChannelAsset {
    client: ManagedCredentialClient,
    bins: &'static [(&'static str, &'static str)],
    skill_dir: &'static str,
    skill_contents: &'static str,
}

const CHANNEL_ASSETS: &[ChannelAsset] = &[
    ChannelAsset {
        client: ManagedCredentialClient::Gmail,
        bins: &[
            ("cw-gmail", CW_GMAIL_SCRIPT),
            ("cw-gdrive", CW_GDRIVE_SCRIPT),
        ],
        skill_dir: "codewire-gmail",
        skill_contents: GMAIL_SKILL,
    },
    ChannelAsset {
        client: ManagedCredentialClient::Slack,
        bins: &[("cw-slack", CW_SLACK_SCRIPT)],
        skill_dir: "codewire-slack",
        skill_contents: SLACK_SKILL,
    },
    ChannelAsset {
        client: ManagedCredentialClient::Messaging,
        bins: &[("cw-messaging", CW_MESSAGING_SCRIPT)],
        skill_dir: "codewire-messaging",
        skill_contents: MESSAGING_SKILL,
    },
    ChannelAsset {
        client: ManagedCredentialClient::Notion,
        bins: &[("cw-notion", CW_NOTION_SCRIPT)],
        skill_dir: "codewire-notion",
        skill_contents: NOTION_SKILL,
    },
];

/// Whether any Assistant channel CLI should be on `PATH` for this Sandbox.
pub(crate) fn has_any_assistant_channel(clients: ManagedCredentialClients) -> bool {
    CHANNEL_ASSETS
        .iter()
        .any(|asset| clients.contains(asset.client))
}

/// The per-user bin directory (`$HOME/.local/bin`) where conditional channel
/// CLIs are materialized.
pub(crate) fn local_bin_dir(home_root: &Path) -> PathBuf {
    home_root.join(".local/bin")
}

/// Synchronize conditional channel CLIs and `SKILL.md` files under `home_root`
/// to match `clients`. Refuses to follow symlinks at any managed path.
pub(crate) fn sync_assistant_channels(
    home_root: &Path,
    owner: Option<FileOwner>,
    clients: ManagedCredentialClients,
) -> io::Result<()> {
    if !is_real_dir(home_root)? {
        return Ok(());
    }
    let bin_dir = local_bin_dir(home_root);
    for asset in CHANNEL_ASSETS {
        let enabled = clients.contains(asset.client);
        if enabled {
            ensure_dir_chain(home_root, &[".local", "bin"], 0o755, owner)?;
            for &(bin_name, bin_contents) in asset.bins {
                let bin_path = bin_dir.join(bin_name);
                write_managed_file(&bin_path, bin_contents.as_bytes(), 0o755, owner)?;
            }
            for skill_root in SKILL_ROOTS {
                let mut parts: Vec<&str> = skill_root.split('/').collect();
                parts.push(asset.skill_dir);
                ensure_dir_chain(home_root, &parts, 0o755, owner)?;
                let skill_path = home_root
                    .join(skill_root)
                    .join(asset.skill_dir)
                    .join("SKILL.md");
                write_managed_file(&skill_path, asset.skill_contents.as_bytes(), 0o644, owner)?;
            }
        } else {
            for &(bin_name, _) in asset.bins {
                remove_if_regular_file(&bin_dir.join(bin_name));
            }
            for skill_root in SKILL_ROOTS {
                let skill_dir = home_root.join(skill_root).join(asset.skill_dir);
                let skill_path = skill_dir.join("SKILL.md");
                remove_if_regular_file(&skill_path);
                // Remove empty managed skill directory without touching non-empty dirs.
                if is_real_dir(&skill_dir).unwrap_or(false) {
                    let _ = fs::remove_dir(&skill_dir);
                }
            }
        }
    }
    Ok(())
}

fn is_real_dir(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_dir()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn ensure_dir_chain(
    root: &Path,
    segments: &[&str],
    mode: u32,
    owner: Option<FileOwner>,
) -> io::Result<()> {
    let mut current = root.to_path_buf();
    for segment in segments {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to traverse non-directory {}", current.display()),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(mode).create(&current)?;
                apply_owner(&current, owner)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_managed_file(
    path: &Path,
    contents: &[u8],
    mode: u32,
    owner: Option<FileOwner>,
) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("refusing to overwrite non-regular file {}", path.display()),
        ));
    }
    write_atomically(path, contents, mode)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    apply_owner(path, owner)?;
    Ok(())
}

fn remove_if_regular_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_file()
    {
        let _ = fs::remove_file(path);
    }
}

fn apply_owner(path: &Path, owner: Option<FileOwner>) -> io::Result<()> {
    let Some(owner) = owner else {
        return Ok(());
    };
    std::os::unix::fs::chown(path, Some(owner.uid), Some(owner.gid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn sync_materializes_only_attached_channels_and_cleans_up_on_detach() {
        let home = tempfile::tempdir().unwrap();
        let gmail_only = ManagedCredentialClients::from_profile_slots(["gmail"]).unwrap();
        sync_assistant_channels(home.path(), None, gmail_only).unwrap();

        assert!(home.path().join(".local/bin/cw-gmail").is_file());
        assert!(!home.path().join(".local/bin/cw-slack").exists());
        assert!(!home.path().join(".local/bin/cw-messaging").exists());
        assert!(
            home.path()
                .join(".claude/skills/codewire-gmail/SKILL.md")
                .is_file()
        );
        assert!(
            home.path()
                .join(".agents/skills/codewire-gmail/SKILL.md")
                .is_file()
        );
        assert!(
            !home
                .path()
                .join(".claude/skills/codewire-slack/SKILL.md")
                .exists()
        );

        let mode = fs::metadata(home.path().join(".local/bin/cw-gmail"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);

        // Detaching gmail and attaching slack + messaging swaps cleanly.
        let slack_msg =
            ManagedCredentialClients::from_profile_slots(["slack", "messaging"]).unwrap();
        sync_assistant_channels(home.path(), None, slack_msg).unwrap();

        assert!(!home.path().join(".local/bin/cw-gmail").exists());
        assert!(
            !home
                .path()
                .join(".claude/skills/codewire-gmail/SKILL.md")
                .exists()
        );
        assert!(home.path().join(".local/bin/cw-slack").is_file());
        assert!(home.path().join(".local/bin/cw-messaging").is_file());
        assert!(
            home.path()
                .join(".claude/skills/codewire-slack/SKILL.md")
                .is_file()
        );
        assert!(
            home.path()
                .join(".agents/skills/codewire-messaging/SKILL.md")
                .is_file()
        );

        // Detaching everything leaves zero managed channel CLIs or skills.
        sync_assistant_channels(home.path(), None, ManagedCredentialClients::default()).unwrap();
        assert!(!home.path().join(".local/bin/cw-slack").exists());
        assert!(!home.path().join(".local/bin/cw-messaging").exists());
    }

    #[test]
    fn sync_refuses_to_follow_symlinked_local_bin() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join(".local")).unwrap();
        symlink(outside.path(), home.path().join(".local/bin")).unwrap();

        let gmail = ManagedCredentialClients::from_profile_slots(["gmail"]).unwrap();
        assert!(sync_assistant_channels(home.path(), None, gmail).is_err());
        assert!(!outside.path().join("cw-gmail").exists());
    }
}
