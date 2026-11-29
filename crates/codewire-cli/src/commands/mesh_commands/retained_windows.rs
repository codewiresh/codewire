//! Windows local state directory backing `~/.codewire` config and selection files.

use super::*;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

const MAX_STATE: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub(crate) enum PrivateFileRefusal {
    #[allow(dead_code)]
    #[error("local Mesh state is mode {0:o}, not owner-only 600")]
    Mode(u32),
    #[error("local Mesh state is not a bounded owner-private regular file")]
    Other,
}

fn check_regular_bounded(path: &Path, maximum: usize) -> anyhow::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > maximum as u64 {
        return Err(PrivateFileRefusal::Other.into());
    }
    Ok(())
}

pub(crate) struct StateDir {
    path: PathBuf,
}

impl StateDir {
    pub(crate) fn open(path: &Path, create: bool) -> anyhow::Result<Option<Self>> {
        if create {
            fs::create_dir_all(path).context("create private local Mesh directory")?;
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    !metadata.file_type().is_symlink() && metadata.is_dir(),
                    "local Mesh state directory is not a regular directory"
                );
                Ok(Some(Self {
                    path: path.to_owned(),
                }))
            }
            Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("open private local Mesh directory"),
        }
    }

    pub(crate) fn read(&self, name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let path = self.path.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("open local Mesh state"),
        }
        check_regular_bounded(&path, MAX_STATE)?;
        let mut file = File::open(&path).context("open local Mesh state")?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_STATE as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_STATE {
            return Err(PrivateFileRefusal::Other.into());
        }
        Ok(Some(bytes))
    }

    pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> anyhow::Result<()> {
        anyhow::ensure!(
            bytes.len() <= MAX_STATE,
            "local Mesh state exceeds its bound"
        );
        let temporary = self
            .path
            .join(format!(".mesh-state-{}", uuid::Uuid::new_v4().simple()));
        let destination = self.path.join(name);
        let result = (|| -> anyhow::Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &destination)?;
            Ok(())
        })();
        if result.is_err() {
            // Best-effort cleanup of the freshly created temporary file.
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    pub(crate) fn remove(&self, name: &str, expected: Option<&[u8]>) -> anyhow::Result<()> {
        let Some(bytes) = self.read(name)? else {
            return Ok(());
        };
        if let Some(expected) = expected {
            anyhow::ensure!(
                bytes == expected,
                "local Mesh record changed before cleanup"
            );
        }
        fs::remove_file(self.path.join(name))?;
        Ok(())
    }
}
