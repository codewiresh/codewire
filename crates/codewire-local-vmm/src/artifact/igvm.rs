//! Format validation for pinned Independent Guest Virtual Machine (IGVM)
//! firmware artifacts (`stage0.igvm`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::ArtifactError;

/// Maximum admitted IGVM firmware image size (64 MiB).
pub(super) const IGVM_LIMIT: u64 = 64 * 1024 * 1024;
const IGVM_MAGIC: [u8; 4] = *b"IGVM";
const FIXED_HEADER_V1_SIZE: u32 = 24;
const FIXED_HEADER_V2_SIZE: u32 = 32;

/// Validates an IGVM v1 or v2 fixed header against the file's actual byte length.
pub(super) fn validate_igvm(file: &mut File, path: &Path) -> Result<(), ArtifactError> {
    let file_len = file
        .metadata()
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?
        .len();
    if file_len < u64::from(FIXED_HEADER_V1_SIZE) || file_len > IGVM_LIMIT {
        return Err(ArtifactError::InvalidIgvm(path.to_owned()));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?;
    let mut header = [0u8; FIXED_HEADER_V1_SIZE as usize];
    file.read_exact(&mut header)
        .map_err(|source| ArtifactError::Inspect {
            path: path.to_owned(),
            source,
        })?;
    if !valid_fixed_header(&header, file_len) {
        return Err(ArtifactError::InvalidIgvm(path.to_owned()));
    }
    Ok(())
}

/// Checks the IGVM fixed header magic, format version (1 or 2), 8-byte aligned
/// variable header bounds, and total file size.
pub(super) fn valid_fixed_header(
    header: &[u8; FIXED_HEADER_V1_SIZE as usize],
    file_len: u64,
) -> bool {
    if header[0..4] != IGVM_MAGIC {
        return false;
    }
    let format_version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let min_offset = match format_version {
        1 => FIXED_HEADER_V1_SIZE,
        2 => FIXED_HEADER_V2_SIZE,
        _ => return false,
    };
    let variable_header_offset = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let variable_header_size = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    let total_file_size = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    let Some(variable_end) = variable_header_offset.checked_add(variable_header_size) else {
        return false;
    };
    variable_header_offset >= min_offset
        && variable_header_offset.is_multiple_of(8)
        && variable_end <= total_file_size
        && u64::from(total_file_size) == file_len
}
