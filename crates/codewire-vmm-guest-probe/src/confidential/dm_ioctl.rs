//! Minimal pure-Rust Linux Device Mapper (`/dev/mapper/control`) ioctl wrapper
//! for creating and activating `dm-integrity` and `dm-crypt` targets without
//! shelling out to `cryptsetup` or linking `libdevicemapper`.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;

use zeroize::Zeroizing;

const DM_CONTROL_PATH: &str = "/dev/mapper/control";
const DM_VERSION_MAJOR: u32 = 4;
const DM_VERSION_MINOR: u32 = 0;
const DM_VERSION_PATCHLEVEL: u32 = 0;

// Linux UAPI `<linux/dm-ioctl.h>`:
// sizeof(struct dm_ioctl) == 312 bytes (0x138).
const DM_IOCTL_STRUCT_LEN: usize = 312;
const DM_TARGET_SPEC_LEN: usize = 40;
const DM_BUFFER_LEN: usize = 16 * 1024;

// `_IOWR(0xfd, cmd, struct dm_ioctl)` -> (3 << 30) | (312 << 16) | (0xfd << 8) | cmd
const fn dm_iowr(cmd: u32) -> libc::Ioctl {
    ((3u32 << 30) | ((DM_IOCTL_STRUCT_LEN as u32) << 16) | (0xfdu32 << 8) | cmd) as libc::Ioctl
}

const DM_DEV_CREATE: libc::Ioctl = dm_iowr(0x03);
const DM_DEV_REMOVE: libc::Ioctl = dm_iowr(0x04);
const DM_DEV_SUSPEND: libc::Ioctl = dm_iowr(0x06);
const DM_TABLE_LOAD: libc::Ioctl = dm_iowr(0x09);

const DM_NAME_LEN: usize = 128;
const DM_UUID_LEN: usize = 129;
const DM_TARGET_TYPE_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum DmIoctlError {
    #[error("open {DM_CONTROL_PATH}: {0}")]
    OpenControl(io::Error),
    #[error("device-mapper parameter {0} is empty, contains NUL, or exceeds kernel limit")]
    InvalidInput(&'static str),
    #[error("device-mapper ioctl {op} for {name} failed: {source}")]
    Ioctl {
        op: &'static str,
        name: String,
        #[source]
        source: io::Error,
    },
}

/// Handle to `/dev/mapper/control`.
pub struct DmControl {
    file: File,
}

impl DmControl {
    /// Opens `/dev/mapper/control` read-write.
    pub fn open() -> Result<Self, DmIoctlError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(DM_CONTROL_PATH)
            .map_err(DmIoctlError::OpenControl)?;
        Ok(Self { file })
    }

    /// Creates a new device-mapper node, loads one single-target table, and
    /// resumes (activates) it so `/dev/mapper/<name>` becomes usable.
    pub fn create_and_activate(
        &self,
        name: &str,
        uuid: &str,
        length_sectors: u64,
        target_type: &str,
        params: &str,
    ) -> Result<(), DmIoctlError> {
        self.create_and_activate_with_flags(name, uuid, length_sectors, target_type, params, 0)
    }

    /// Creates a read-only device-mapper node (setting `DM_READONLY_FLAG`,
    /// required by `dm-verity`), loads one single-target table, and activates it.
    pub fn create_and_activate_readonly(
        &self,
        name: &str,
        uuid: &str,
        length_sectors: u64,
        target_type: &str,
        params: &str,
    ) -> Result<(), DmIoctlError> {
        const DM_READONLY_FLAG: u32 = 1 << 0;
        self.create_and_activate_with_flags(
            name,
            uuid,
            length_sectors,
            target_type,
            params,
            DM_READONLY_FLAG,
        )
    }

    fn create_and_activate_with_flags(
        &self,
        name: &str,
        uuid: &str,
        length_sectors: u64,
        target_type: &str,
        params: &str,
        load_flags: u32,
    ) -> Result<(), DmIoctlError> {
        let mut create_buf = build_dm_ioctl_header(name, uuid, 0)?;
        self.ioctl("DM_DEV_CREATE", name, DM_DEV_CREATE, &mut create_buf)?;

        let mut load_buf =
            build_table_load_buffer(name, uuid, length_sectors, target_type, params, load_flags)?;
        if let Err(err) = self.ioctl("DM_TABLE_LOAD", name, DM_TABLE_LOAD, &mut load_buf) {
            // Best-effort cleanup of the just-created inactive node; return the load error.
            let _ = self.remove(name);
            return Err(err);
        }

        // `DM_DEV_SUSPEND` with `flags == 0` (no `DM_SUSPEND_FLAG`) resumes the
        // inactive table into the live slot.
        let mut resume_buf = build_dm_ioctl_header(name, uuid, 0)?;
        if let Err(err) = self.ioctl(
            "DM_DEV_SUSPEND(resume)",
            name,
            DM_DEV_SUSPEND,
            &mut resume_buf,
        ) {
            // Best-effort cleanup of the unresumed node; return the resume error.
            let _ = self.remove(name);
            return Err(err);
        }
        Ok(())
    }

    /// Removes a device-mapper node by name.
    pub fn remove(&self, name: &str) -> Result<(), DmIoctlError> {
        let mut buf = build_dm_ioctl_header(name, "", 0)?;
        self.ioctl("DM_DEV_REMOVE", name, DM_DEV_REMOVE, &mut buf)
    }

    fn ioctl(
        &self,
        op: &'static str,
        name: &str,
        request: libc::Ioctl,
        buf: &mut [u8],
    ) -> Result<(), DmIoctlError> {
        // SAFETY: `self.file` is an open `/dev/mapper/control` descriptor and
        // `buf` begins with a valid 312-byte Linux `struct dm_ioctl` whose
        // `data_size` equals `buf.len()`.
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), request, buf.as_mut_ptr()) };
        if rc != 0 {
            return Err(DmIoctlError::Ioctl {
                op,
                name: name.to_owned(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(())
    }
}

/// Builds a 16 KiB buffer starting with `struct dm_ioctl` (312 bytes).
fn build_dm_ioctl_header(name: &str, uuid: &str, flags: u32) -> Result<Vec<u8>, DmIoctlError> {
    if name.is_empty() || name.len() >= DM_NAME_LEN || name.as_bytes().contains(&0) {
        return Err(DmIoctlError::InvalidInput("name"));
    }
    if uuid.len() >= DM_UUID_LEN || uuid.as_bytes().contains(&0) {
        return Err(DmIoctlError::InvalidInput("uuid"));
    }
    let mut buf = vec![0u8; DM_BUFFER_LEN];
    let data_size = u32::try_from(DM_BUFFER_LEN).map_err(|_| DmIoctlError::InvalidInput("size"))?;
    let data_start =
        u32::try_from(DM_IOCTL_STRUCT_LEN).map_err(|_| DmIoctlError::InvalidInput("start"))?;
    // version[3] at 0..12
    buf[0..4].copy_from_slice(&DM_VERSION_MAJOR.to_le_bytes());
    buf[4..8].copy_from_slice(&DM_VERSION_MINOR.to_le_bytes());
    buf[8..12].copy_from_slice(&DM_VERSION_PATCHLEVEL.to_le_bytes());
    // data_size at 12..16, data_start at 16..20
    buf[12..16].copy_from_slice(&data_size.to_le_bytes());
    buf[16..20].copy_from_slice(&data_start.to_le_bytes());
    // flags at 36..40
    buf[36..40].copy_from_slice(&flags.to_le_bytes());
    // name[128] at 48..176
    buf[48..48 + name.len()].copy_from_slice(name.as_bytes());
    // uuid[129] at 176..305
    buf[176..176 + uuid.len()].copy_from_slice(uuid.as_bytes());
    Ok(buf)
}

/// Builds a `DM_TABLE_LOAD` ioctl buffer with one `struct dm_target_spec`
/// (40 bytes) followed by NUL-terminated `params` padded to 8 bytes.
fn build_table_load_buffer(
    name: &str,
    uuid: &str,
    length_sectors: u64,
    target_type: &str,
    params: &str,
    flags: u32,
) -> Result<Zeroizing<Vec<u8>>, DmIoctlError> {
    if length_sectors == 0 {
        return Err(DmIoctlError::InvalidInput("length_sectors"));
    }
    if target_type.is_empty()
        || target_type.len() >= DM_TARGET_TYPE_LEN
        || target_type.as_bytes().contains(&0)
    {
        return Err(DmIoctlError::InvalidInput("target_type"));
    }
    if params.is_empty() || params.as_bytes().contains(&0) {
        return Err(DmIoctlError::InvalidInput("params"));
    }

    let params_len_padded = (params.len() + 1).next_multiple_of(8);
    let total_payload = DM_TARGET_SPEC_LEN + params_len_padded;
    if DM_IOCTL_STRUCT_LEN + total_payload > DM_BUFFER_LEN {
        return Err(DmIoctlError::InvalidInput("params"));
    }

    let mut buf = Zeroizing::new(build_dm_ioctl_header(name, uuid, flags)?);
    // target_count at offset 20..24
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());

    let spec = DM_IOCTL_STRUCT_LEN;
    // sector_start: u64 at spec+0..8 (0)
    // length: u64 at spec+8..16
    buf[spec + 8..spec + 16].copy_from_slice(&length_sectors.to_le_bytes());
    // status: i32 at spec+16..20 (0)
    // next: u32 at spec+20..24
    let next_offset =
        u32::try_from(total_payload).map_err(|_| DmIoctlError::InvalidInput("next"))?;
    buf[spec + 20..spec + 24].copy_from_slice(&next_offset.to_le_bytes());
    // target_type[16] at spec+24..40
    buf[spec + 24..spec + 24 + target_type.len()].copy_from_slice(target_type.as_bytes());
    // params string at spec+40..
    let param_start = spec + DM_TARGET_SPEC_LEN;
    buf[param_start..param_start + params.len()].copy_from_slice(params.as_bytes());
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_dm_table_load_ioctl_header_and_target_spec() {
        let buf = build_table_load_buffer(
            "cw-conf-test",
            "CW-TEST-UUID",
            2048,
            "integrity",
            "/dev/vdb 32784 32 J 2 block_size:4096 internal_hash:hmac(sha256):00",
            0,
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 4);
        assert_eq!(
            u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            u32::try_from(DM_BUFFER_LEN).unwrap()
        );
        assert_eq!(
            u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            u32::try_from(DM_IOCTL_STRUCT_LEN).unwrap()
        );
        assert_eq!(u32::from_le_bytes(buf[20..24].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(buf[36..40].try_into().unwrap()), 0);
        assert_eq!(&buf[48..60], b"cw-conf-test");
        assert_eq!(&buf[176..188], b"CW-TEST-UUID");
        let spec = DM_IOCTL_STRUCT_LEN;
        assert_eq!(
            u64::from_le_bytes(buf[spec + 8..spec + 16].try_into().unwrap()),
            2048
        );
        assert_eq!(&buf[spec + 24..spec + 33], b"integrity");
        assert!(
            u32::from_le_bytes(buf[spec + 20..spec + 24].try_into().unwrap()).is_multiple_of(8)
        );

        let ro_buf = build_table_load_buffer(
            "cw-conf-verity",
            "CW-VERITY",
            8192,
            "verity",
            "1 /dev/vdc /dev/vdc 4096 4096 1024 1024 sha256 aa bb",
            1,
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(ro_buf[36..40].try_into().unwrap()), 1);
    }

    #[test]
    fn rejects_invalid_dm_names_or_zero_sectors() {
        assert!(matches!(
            build_table_load_buffer("", "u", 10, "crypt", "p", 0),
            Err(DmIoctlError::InvalidInput("name"))
        ));
        assert!(matches!(
            build_table_load_buffer("bad\0name", "u", 10, "crypt", "p", 0),
            Err(DmIoctlError::InvalidInput("name"))
        ));
        assert!(matches!(
            build_table_load_buffer("ok", "u", 0, "crypt", "p", 0),
            Err(DmIoctlError::InvalidInput("length_sectors"))
        ));
    }
}
