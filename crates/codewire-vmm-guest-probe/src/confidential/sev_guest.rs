//! AMD SEV-SNP 1184-byte attestation report decoder, Trustee-compatible JSON
//! serializer, and Linux `/dev/sev-guest` `SNP_GET_REPORT` ioctl wrapper.

use std::fmt;

use serde::{Deserialize, Serialize, Serializer, ser::SerializeTuple};

/// Exact byte length of an AMD SEV-SNP attestation report (`ATT_REP_FW_LEN`).
pub const SNP_REPORT_LEN: usize = 1184;
/// Minimum attestation report version accepted by Trustee's SNP verifier.
pub const MIN_REPORT_VERSION: u32 = 2;
/// Maximum attestation report version supported by this decoder.
pub const MAX_REPORT_VERSION: u32 = 5;
/// Path to the Linux SEV-SNP guest device node.
pub const SEV_GUEST_DEVICE_PATH: &str = "/dev/sev-guest";

const AMD_FAMILY_TURIN: u8 = 0x1a;

#[derive(Debug, thiserror::Error)]
pub enum SevGuestError {
    #[error("SEV-SNP attestation report must be {SNP_REPORT_LEN} bytes (got {0})")]
    InvalidLength(usize),
    #[error("unsupported SEV-SNP attestation report version {0}")]
    UnsupportedVersion(u32),
    #[error("SEV-SNP report VMPL must be 0 (got {0})")]
    UnexpectedVmpl(u32),
    #[error("open {SEV_GUEST_DEVICE_PATH}: {0}")]
    OpenDevice(std::io::Error),
    #[error("SNP_GET_REPORT ioctl failed: {0}")]
    Ioctl(std::io::Error),
    #[error("AMD Secure Processor returned non-zero firmware error {0:#x}")]
    FirmwareError(u64),
    #[error("AMD Secure Processor returned non-zero report status {0:#x} or invalid size {1}")]
    ReportResponseError(u32, u32),
}

/// AMD SEV-SNP TCB version matching `virtee/sev 7.1.0` JSON layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbVersion {
    pub fmc: Option<u8>,
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

impl TcbVersion {
    fn from_bytes(bytes: [u8; 8], turin: bool) -> Self {
        if turin {
            Self {
                fmc: Some(bytes[0]),
                bootloader: bytes[1],
                tee: bytes[2],
                snp: bytes[3],
                microcode: bytes[7],
            }
        } else {
            Self {
                fmc: None,
                bootloader: bytes[0],
                tee: bytes[1],
                snp: bytes[6],
                microcode: bytes[7],
            }
        }
    }
}

/// Firmware version triple (`current` / `committed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareVersion {
    pub major: u8,
    pub minor: u8,
    pub build: u8,
}

impl fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.build)
    }
}

/// Sanitized non-secret fields extracted from an AMD SEV-SNP attestation
/// report for per-sandbox trust reporting (#76, #2321). Explicitly excludes
/// launch measurements, chip IDs, report IDs, report_data, host_data, key
/// digests, family/image IDs, and raw signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpReportMetadata {
    pub report_version: u32,
    pub vmpl: u32,
    pub guest_svn: u32,
    pub sig_algo: u32,
    pub policy: u64,
    pub plat_info: u64,
    pub cpuid_family: Option<u8>,
    pub cpuid_model: Option<u8>,
    pub cpuid_stepping: Option<u8>,
    pub firmware_current: String,
    pub firmware_committed: String,
    pub reported_tcb: TcbVersion,
    pub current_tcb: TcbVersion,
    pub committed_tcb: TcbVersion,
}

/// ECDSA P-384 signature embedded in an SEV-SNP attestation report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ReportSignature {
    #[serde(serialize_with = "serialize_u8_array")]
    pub r: [u8; 72],
    #[serde(serialize_with = "serialize_u8_array")]
    pub s: [u8; 72],
}

/// Parsed AMD SEV-SNP attestation report whose JSON representation matches
/// `sev::firmware::guest::AttestationReport` (`sev 7.1.0`, Trustee `v0.21.0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SnpAttestationReport {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub family_id: [u8; 16],
    pub image_id: [u8; 16],
    pub vmpl: u32,
    pub sig_algo: u32,
    pub current_tcb: TcbVersion,
    pub plat_info: u64,
    pub key_info: u32,
    #[serde(serialize_with = "serialize_u8_array")]
    pub report_data: [u8; 64],
    #[serde(serialize_with = "serialize_u8_array")]
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    #[serde(serialize_with = "serialize_u8_array")]
    pub id_key_digest: [u8; 48],
    #[serde(serialize_with = "serialize_u8_array")]
    pub author_key_digest: [u8; 48],
    pub report_id: [u8; 32],
    pub report_id_ma: [u8; 32],
    pub reported_tcb: TcbVersion,
    pub cpuid_fam_id: Option<u8>,
    pub cpuid_mod_id: Option<u8>,
    pub cpuid_step: Option<u8>,
    #[serde(serialize_with = "serialize_u8_array")]
    pub chip_id: [u8; 64],
    pub committed_tcb: TcbVersion,
    pub current: FirmwareVersion,
    pub committed: FirmwareVersion,
    pub launch_tcb: TcbVersion,
    pub launch_mit_vector: Option<u64>,
    pub current_mit_vector: Option<u64>,
    pub signature: ReportSignature,
}

impl SnpAttestationReport {
    /// Decodes a raw 1184-byte AMD SEV-SNP firmware attestation report.
    pub fn from_raw_bytes(bytes: &[u8]) -> Result<Self, SevGuestError> {
        if bytes.len() != SNP_REPORT_LEN {
            return Err(SevGuestError::InvalidLength(bytes.len()));
        }
        let version = read_u32(bytes, 0x000);
        if !(MIN_REPORT_VERSION..=MAX_REPORT_VERSION).contains(&version) {
            return Err(SevGuestError::UnsupportedVersion(version));
        }
        let vmpl = read_u32(bytes, 0x030);
        if vmpl != 0 {
            return Err(SevGuestError::UnexpectedVmpl(vmpl));
        }

        let (cpuid_fam_id, cpuid_mod_id, cpuid_step) = if version >= 3 {
            (Some(bytes[0x188]), Some(bytes[0x189]), Some(bytes[0x18a]))
        } else {
            (None, None, None)
        };
        let chip_id: [u8; 64] = read_array(bytes, 0x1a0);
        let turin = match cpuid_fam_id {
            Some(family) => family == AMD_FAMILY_TURIN,
            // Version 2 omits CPUID; Turin chips populate only the first 8 bytes
            // of chip_id with zeros in bytes 8..64.
            None => chip_id[..8].iter().any(|&b| b != 0) && chip_id[8..].iter().all(|&b| b == 0),
        };

        let (launch_mit_vector, current_mit_vector) = if version >= 5 {
            (Some(read_u64(bytes, 0x1f8)), Some(read_u64(bytes, 0x200)))
        } else {
            (None, None)
        };

        Ok(Self {
            version,
            guest_svn: read_u32(bytes, 0x004),
            policy: read_u64(bytes, 0x008),
            family_id: read_array(bytes, 0x010),
            image_id: read_array(bytes, 0x020),
            vmpl,
            sig_algo: read_u32(bytes, 0x034),
            current_tcb: TcbVersion::from_bytes(read_array(bytes, 0x038), turin),
            plat_info: read_u64(bytes, 0x040),
            key_info: read_u32(bytes, 0x048),
            report_data: read_array(bytes, 0x050),
            measurement: read_array(bytes, 0x090),
            host_data: read_array(bytes, 0x0c0),
            id_key_digest: read_array(bytes, 0x0e0),
            author_key_digest: read_array(bytes, 0x110),
            report_id: read_array(bytes, 0x140),
            report_id_ma: read_array(bytes, 0x160),
            reported_tcb: TcbVersion::from_bytes(read_array(bytes, 0x180), turin),
            cpuid_fam_id,
            cpuid_mod_id,
            cpuid_step,
            chip_id,
            committed_tcb: TcbVersion::from_bytes(read_array(bytes, 0x1e0), turin),
            current: FirmwareVersion {
                major: bytes[0x1e8],
                minor: bytes[0x1e9],
                build: bytes[0x1ea],
            },
            committed: FirmwareVersion {
                major: bytes[0x1ec],
                minor: bytes[0x1ed],
                build: bytes[0x1ee],
            },
            launch_tcb: TcbVersion::from_bytes(read_array(bytes, 0x1f0), turin),
            launch_mit_vector,
            current_mit_vector,
            signature: ReportSignature {
                r: read_array(bytes, 0x2a0),
                s: read_array(bytes, 0x2e8),
            },
        })
    }

    /// Extracts only non-secret hardware metadata suitable for per-sandbox
    /// trust reporting. Sensitive report fields (`measurement`, `chip_id`,
    /// `report_id`, `report_id_ma`, `report_data`, `host_data`, key digests,
    /// `signature`) are never included.
    pub fn to_sanitized_metadata(&self) -> SnpReportMetadata {
        SnpReportMetadata {
            report_version: self.version,
            vmpl: self.vmpl,
            guest_svn: self.guest_svn,
            sig_algo: self.sig_algo,
            policy: self.policy,
            plat_info: self.plat_info,
            cpuid_family: self.cpuid_fam_id,
            cpuid_model: self.cpuid_mod_id,
            cpuid_stepping: self.cpuid_step,
            firmware_current: self.current.to_string(),
            firmware_committed: self.committed.to_string(),
            reported_tcb: self.reported_tcb,
            current_tcb: self.current_tcb,
            committed_tcb: self.committed_tcb,
        }
    }

    /// Constant-time comparison of the AMD Secure Processor `HOST_DATA` field
    /// against an expected 32-byte `SHA-256(init_data)` digest.
    #[must_use]
    pub fn matches_host_data(&self, expected: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for (lhs, rhs) in self.host_data.iter().zip(expected.iter()) {
            diff |= lhs ^ rhs;
        }
        std::hint::black_box(diff) == 0
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(read_array(bytes, offset))
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(read_array(bytes, offset))
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[offset..offset + N]);
    out
}

fn serialize_u8_array<S: Serializer, const N: usize>(
    value: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut tuple = serializer.serialize_tuple(N)?;
    for &byte in value {
        tuple.serialize_element(&byte)?;
    }
    tuple.end()
}

/// Fetches a hardware-signed SEV-SNP attestation report at VMPL 0 from
/// `/dev/sev-guest` binding `report_data` (64 bytes).
#[cfg(target_os = "linux")]
pub fn fetch_snp_report(report_data: [u8; 64]) -> Result<SnpAttestationReport, SevGuestError> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    // Linux UAPI `<linux/sev-guest.h>`:
    // `#define SNP_GET_REPORT _IOWR('S', 0x0, struct snp_guest_request_ioctl)`
    // sizeof(snp_guest_request_ioctl) == 32 bytes -> 0xC020_5300.
    const SNP_GET_REPORT: libc::Ioctl = 0xC020_5300_u32 as libc::Ioctl;
    const MSG_REPORT_RESP_HEADER_LEN: usize = 32;
    const MSG_REPORT_RESP_BUF_LEN: usize = 4000;

    #[repr(C)]
    struct SnpReportReq {
        user_data: [u8; 64],
        vmpl: u32,
        rsvd: [u8; 28],
    }

    #[repr(C)]
    struct SnpGuestRequestIoctl {
        msg_version: u8,
        pad: [u8; 7],
        req_data: u64,
        resp_data: u64,
        exitinfo: u64,
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(SEV_GUEST_DEVICE_PATH)
        .map_err(SevGuestError::OpenDevice)?;

    let req = SnpReportReq {
        user_data: report_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut resp = [0u8; MSG_REPORT_RESP_BUF_LEN];
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        pad: [0u8; 7],
        req_data: (&raw const req) as usize as u64,
        resp_data: (&raw mut resp) as usize as u64,
        exitinfo: 0,
    };

    // SAFETY: `file` is an open `/dev/sev-guest` descriptor; `ioctl_arg` matches
    // the Linux `snp_guest_request_ioctl` C layout, and both `req` (96 bytes) and
    // `resp` (4000 bytes) live on the stack for the duration of the ioctl without
    // overlapping.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), SNP_GET_REPORT, &mut ioctl_arg) };
    if rc != 0 {
        return Err(SevGuestError::Ioctl(std::io::Error::last_os_error()));
    }
    if ioctl_arg.exitinfo != 0 {
        return Err(SevGuestError::FirmwareError(ioctl_arg.exitinfo));
    }

    // Response buffer header (`struct snp_report_resp`):
    // u32 status, u32 report_size, [u8; 24] reserved, then raw report bytes.
    let status = read_u32(&resp, 0);
    let report_size = read_u32(&resp, 4);
    let report_len = usize::try_from(report_size)
        .map_err(|_| SevGuestError::ReportResponseError(status, report_size))?;
    if status != 0 || report_len != SNP_REPORT_LEN {
        return Err(SevGuestError::ReportResponseError(status, report_size));
    }
    SnpAttestationReport::from_raw_bytes(
        &resp[MSG_REPORT_RESP_HEADER_LEN..MSG_REPORT_RESP_HEADER_LEN + SNP_REPORT_LEN],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_v5_report_bytes(turin: bool) -> [u8; SNP_REPORT_LEN] {
        let mut raw = [0u8; SNP_REPORT_LEN];
        raw[0x000..0x004].copy_from_slice(&5u32.to_le_bytes()); // version 5
        raw[0x004..0x008].copy_from_slice(&1u32.to_le_bytes()); // guest_svn
        raw[0x008..0x010].copy_from_slice(&0x30000u64.to_le_bytes()); // policy
        raw[0x030..0x034].copy_from_slice(&0u32.to_le_bytes()); // vmpl 0
        raw[0x034..0x038].copy_from_slice(&1u32.to_le_bytes()); // sig_algo ECDSA P-384
        raw[0x040..0x048].copy_from_slice(&0x1u64.to_le_bytes()); // plat_info smt_enabled
        raw[0x050..0x090].fill(0x11); // report_data
        raw[0x090..0x0c0].fill(0x22); // measurement
        raw[0x0c0..0x0e0].fill(0x33); // host_data
        if turin {
            raw[0x180..0x188].copy_from_slice(&[7, 4, 2, 12, 0, 0, 0, 99]);
            raw[0x188] = AMD_FAMILY_TURIN;
        } else {
            raw[0x180..0x188].copy_from_slice(&[4, 2, 0, 0, 0, 0, 12, 99]);
            raw[0x188] = 0x19;
        }
        raw[0x189] = 0x11;
        raw[0x18a] = 0x01;
        raw[0x1a0..0x1e0].fill(0x44); // chip_id
        raw[0x1e8..0x1eb].copy_from_slice(&[1, 55, 22]); // current version
        raw[0x1f8..0x200].copy_from_slice(&0x1234u64.to_le_bytes()); // launch_mit_vector
        raw[0x200..0x208].copy_from_slice(&0x5678u64.to_le_bytes()); // current_mit_vector
        raw[0x2a0..0x2e8].fill(0xaa); // signature.r
        raw[0x2e8..0x330].fill(0xbb); // signature.s
        raw
    }

    #[test]
    fn decodes_genoa_and_turin_v5_reports_and_serializes_for_trustee() {
        let genoa = SnpAttestationReport::from_raw_bytes(&sample_v5_report_bytes(false)).unwrap();
        assert_eq!(genoa.version, 5);
        assert_eq!(genoa.policy, 0x30000);
        assert_eq!(genoa.reported_tcb.fmc, None);
        assert_eq!(genoa.reported_tcb.bootloader, 4);
        assert_eq!(genoa.reported_tcb.tee, 2);
        assert_eq!(genoa.reported_tcb.snp, 12);
        assert_eq!(genoa.reported_tcb.microcode, 99);
        assert_eq!(genoa.launch_mit_vector, Some(0x1234));
        assert_eq!(genoa.current_mit_vector, Some(0x5678));

        let json = serde_json::to_value(genoa).unwrap();
        assert_eq!(json["version"], 5);
        assert_eq!(json["policy"], 0x30000);
        assert_eq!(json["report_data"].as_array().unwrap().len(), 64);
        assert_eq!(json["measurement"].as_array().unwrap().len(), 48);
        assert_eq!(json["signature"]["r"].as_array().unwrap().len(), 72);

        let turin = SnpAttestationReport::from_raw_bytes(&sample_v5_report_bytes(true)).unwrap();
        assert_eq!(turin.reported_tcb.fmc, Some(7));
        assert_eq!(turin.reported_tcb.bootloader, 4);
        assert_eq!(turin.reported_tcb.tee, 2);
        assert_eq!(turin.reported_tcb.snp, 12);
        assert_eq!(turin.reported_tcb.microcode, 99);
    }

    #[test]
    fn rejects_wrong_length_version_or_nonzero_vmpl() {
        assert!(matches!(
            SnpAttestationReport::from_raw_bytes(&[0u8; 64]),
            Err(SevGuestError::InvalidLength(64))
        ));

        let mut bad_ver = sample_v5_report_bytes(false);
        bad_ver[0..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            SnpAttestationReport::from_raw_bytes(&bad_ver),
            Err(SevGuestError::UnsupportedVersion(1))
        ));

        let mut bad_vmpl = sample_v5_report_bytes(false);
        bad_vmpl[0x030..0x034].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            SnpAttestationReport::from_raw_bytes(&bad_vmpl),
            Err(SevGuestError::UnexpectedVmpl(1))
        ));
    }
}
