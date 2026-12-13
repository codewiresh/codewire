use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;

pub const GUEST_PROGRESS_VSOCK_PORT: u32 = 7_776;
pub const PROGRESS_CHALLENGE_LEN: usize = 32;
pub const PROGRESS_REQUEST_LEN: usize = 64;
pub const PROGRESS_FRAME_LEN: usize = 96;

const REQUEST_MAGIC: &[u8; 8] = b"CWPRQ1\0\0";
const FRAME_MAGIC: &[u8; 8] = b"CWPRG1\0\0";
const FRAME_AUTHENTICATED_LEN: usize = 64;
const FRAME_TAG_LEN: usize = 32;
const TOKEN_MIN_LEN: usize = 32;
const TOKEN_MAX_LEN: usize = 512;
const FLAG_TERMINAL: u16 = 1;
const FLAG_FAILURE: u16 = 2;
const FRAME_DOMAIN: &[u8] = b"codewire-guest-progress-frame-v1\0";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum GuestBootStage {
    StateMounted = 1,
    CgroupsReady = 2,
    DisksAdmitted = 3,
    RootMounted = 4,
    SetupHeaderReady = 5,
    SetupContentReady = 6,
    RootLayersReady = 7,
    WorkspacePlanReady = 8,
    OwnershipReady = 9,
    ContainerControlReady = 10,
    RootGenerationReady = 11,
    PersistentLayoutReady = 12,
    RuncLaunching = 13,
    RuncRunning = 14,
    WorkspaceRunning = 15,
    DaemonStarted = 16,
    SetupFailed = 17,
    WorkspaceFailed = 18,
    /// Docker is enabled but the workspace image has no Docker tooling.
    DockerToolingMissing = 19,
    /// The daemon refused a workspace launch before it ran: the host side it
    /// waits for never came, or the launch expired (#6281).
    WorkspaceLaunchRefused = 20,
    /// Confidential SEV-SNP guest verified its measured init_data and cw-runtime
    /// catalog and is ready for the host network worker before dialing KBS.
    ConfidentialInitVerified = 21,
    /// Confidential SEV-SNP guest is running Trustee KBS RCAR attestation.
    ConfidentialKbsAttesting = 22,
    /// Confidential SEV-SNP guest is unlocking encrypted dm-integrity/dm-crypt storage.
    ConfidentialStorageUnlocking = 23,
    /// Confidential SEV-SNP guest is formatting a fresh encrypted volume on first boot.
    ConfidentialStorageFormatting = 24,
    /// Confidential SEV-SNP guest mounted its encrypted /state volume.
    ConfidentialStorageMounted = 25,
    /// Confidential SEV-SNP guest is activating dm-verity over CWIMAGE1.
    ConfidentialImageVerifying = 26,
    WorkspaceNetSeedFailed = 27,
    WorkspaceNetTunOpenFailed = 28,
    WorkspaceNetTunAttachFailed = 29,
    WorkspaceNetLoopbackFailed = 30,
    WorkspaceNetLinkFailed = 31,
    WorkspaceNetAddressFailed = 32,
    WorkspaceNetRouteFailed = 33,
    WorkspaceNetIpvSixFailed = 34,
    WorkspaceNetTopologyFailed = 35,
    WorkspaceNetAsyncFailed = 36,
    WorkspaceNetVsockFailed = 37,
    WorkspaceNetCapsFailed = 38,
    WorkspaceNetReadyFailed = 39,
    WorkspaceNetPublishFailed = 40,
    WorkspaceNetPeerFailed = 41,
    WorkspaceNetHandshakeTimeout = 42,
    WorkspaceNetHelloReadFailed = 43,
    WorkspaceNetHelloAuthFailed = 44,
    WorkspaceNetAckWriteFailed = 45,
    WorkspaceNetReadyReadFailed = 46,
    WorkspaceNetReadyAuthFailed = 47,
    WorkspaceNetSessionFailed = 48,
    WorkspaceNetTrustReadFailed = 49,
    WorkspaceNetTrustAuthFailed = 50,
    WorkspaceNetStartFailed = 51,
    WorkspaceNetHostFailed = 52,
}

impl GuestBootStage {
    pub fn from_persisted(value: &str) -> Option<Self> {
        match value {
            "state-mounted" => Some(Self::StateMounted),
            "cgroups-ready" => Some(Self::CgroupsReady),
            "disks-admitted" => Some(Self::DisksAdmitted),
            "root-mounted" => Some(Self::RootMounted),
            "setup-header-ready" => Some(Self::SetupHeaderReady),
            "setup-content-ready" => Some(Self::SetupContentReady),
            "root-layers-ready" => Some(Self::RootLayersReady),
            "workspace-plan-ready" => Some(Self::WorkspacePlanReady),
            "ownership-ready" => Some(Self::OwnershipReady),
            "container-control-ready" => Some(Self::ContainerControlReady),
            "root-generation-ready" => Some(Self::RootGenerationReady),
            "persistent-layout-ready" => Some(Self::PersistentLayoutReady),
            "runc-launching" => Some(Self::RuncLaunching),
            "runc-running" => Some(Self::RuncRunning),
            "workspace-running" => Some(Self::WorkspaceRunning),
            "daemon-started" => Some(Self::DaemonStarted),
            "workspace-docker-tooling-missing" => Some(Self::DockerToolingMissing),
            "workspace-launch-refused" => Some(Self::WorkspaceLaunchRefused),
            "confidential-init-verified" => Some(Self::ConfidentialInitVerified),
            "confidential-kbs-attesting" => Some(Self::ConfidentialKbsAttesting),
            "confidential-storage-unlocking" => Some(Self::ConfidentialStorageUnlocking),
            "confidential-storage-formatting" => Some(Self::ConfidentialStorageFormatting),
            "confidential-storage-mounted" => Some(Self::ConfidentialStorageMounted),
            "confidential-image-verifying" => Some(Self::ConfidentialImageVerifying),
            "workspace-net-seed-failed" => Some(Self::WorkspaceNetSeedFailed),
            "workspace-net-tun-open-failed" => Some(Self::WorkspaceNetTunOpenFailed),
            "workspace-net-tun-attach-failed" => Some(Self::WorkspaceNetTunAttachFailed),
            "workspace-net-loopback-failed" => Some(Self::WorkspaceNetLoopbackFailed),
            "workspace-net-link-failed" => Some(Self::WorkspaceNetLinkFailed),
            "workspace-net-address-failed" => Some(Self::WorkspaceNetAddressFailed),
            "workspace-net-route-failed" => Some(Self::WorkspaceNetRouteFailed),
            "workspace-net-ipv-six-failed" => Some(Self::WorkspaceNetIpvSixFailed),
            "workspace-net-topology-failed" => Some(Self::WorkspaceNetTopologyFailed),
            "workspace-net-async-failed" => Some(Self::WorkspaceNetAsyncFailed),
            "workspace-net-vsock-failed" => Some(Self::WorkspaceNetVsockFailed),
            "workspace-net-caps-failed" => Some(Self::WorkspaceNetCapsFailed),
            "workspace-net-ready-failed" => Some(Self::WorkspaceNetReadyFailed),
            "workspace-net-publish-failed" => Some(Self::WorkspaceNetPublishFailed),
            "workspace-net-peer-failed" => Some(Self::WorkspaceNetPeerFailed),
            "workspace-net-handshake-timeout" => Some(Self::WorkspaceNetHandshakeTimeout),
            "workspace-net-hello-read-failed" => Some(Self::WorkspaceNetHelloReadFailed),
            "workspace-net-hello-auth-failed" => Some(Self::WorkspaceNetHelloAuthFailed),
            "workspace-net-ack-write-failed" => Some(Self::WorkspaceNetAckWriteFailed),
            "workspace-net-ready-read-failed" => Some(Self::WorkspaceNetReadyReadFailed),
            "workspace-net-ready-auth-failed" => Some(Self::WorkspaceNetReadyAuthFailed),
            "workspace-net-session-failed" => Some(Self::WorkspaceNetSessionFailed),
            "workspace-net-trust-read-failed" => Some(Self::WorkspaceNetTrustReadFailed),
            "workspace-net-trust-auth-failed" => Some(Self::WorkspaceNetTrustAuthFailed),
            "workspace-net-start-failed" => Some(Self::WorkspaceNetStartFailed),
            "workspace-net-host-failed" => Some(Self::WorkspaceNetHostFailed),
            value if value.starts_with("setup-") => Some(Self::SetupFailed),
            value if value.starts_with("workspace-") || value == "workspace-container-exited" => {
                Some(Self::WorkspaceFailed)
            }
            _ => None,
        }
    }

    /// The closed recorded stage name when the guest failed inside the network
    /// agent or its startup handshake; safe to print as runtime text (#6501).
    pub const fn network_failure_stage(self) -> Option<&'static str> {
        match self {
            Self::WorkspaceNetSeedFailed => Some("workspace-net-seed-failed"),
            Self::WorkspaceNetTunOpenFailed => Some("workspace-net-tun-open-failed"),
            Self::WorkspaceNetTunAttachFailed => Some("workspace-net-tun-attach-failed"),
            Self::WorkspaceNetLoopbackFailed => Some("workspace-net-loopback-failed"),
            Self::WorkspaceNetLinkFailed => Some("workspace-net-link-failed"),
            Self::WorkspaceNetAddressFailed => Some("workspace-net-address-failed"),
            Self::WorkspaceNetRouteFailed => Some("workspace-net-route-failed"),
            Self::WorkspaceNetIpvSixFailed => Some("workspace-net-ipv-six-failed"),
            Self::WorkspaceNetTopologyFailed => Some("workspace-net-topology-failed"),
            Self::WorkspaceNetAsyncFailed => Some("workspace-net-async-failed"),
            Self::WorkspaceNetVsockFailed => Some("workspace-net-vsock-failed"),
            Self::WorkspaceNetCapsFailed => Some("workspace-net-caps-failed"),
            Self::WorkspaceNetReadyFailed => Some("workspace-net-ready-failed"),
            Self::WorkspaceNetPublishFailed => Some("workspace-net-publish-failed"),
            Self::WorkspaceNetPeerFailed => Some("workspace-net-peer-failed"),
            Self::WorkspaceNetHandshakeTimeout => Some("workspace-net-handshake-timeout"),
            Self::WorkspaceNetHelloReadFailed => Some("workspace-net-hello-read-failed"),
            Self::WorkspaceNetHelloAuthFailed => Some("workspace-net-hello-auth-failed"),
            Self::WorkspaceNetAckWriteFailed => Some("workspace-net-ack-write-failed"),
            Self::WorkspaceNetReadyReadFailed => Some("workspace-net-ready-read-failed"),
            Self::WorkspaceNetReadyAuthFailed => Some("workspace-net-ready-auth-failed"),
            Self::WorkspaceNetSessionFailed => Some("workspace-net-session-failed"),
            Self::WorkspaceNetTrustReadFailed => Some("workspace-net-trust-read-failed"),
            Self::WorkspaceNetTrustAuthFailed => Some("workspace-net-trust-auth-failed"),
            Self::WorkspaceNetStartFailed => Some("workspace-net-start-failed"),
            Self::WorkspaceNetHostFailed => Some("workspace-net-host-failed"),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        self.is_failure() || matches!(self, Self::DaemonStarted)
    }

    pub fn is_failure(self) -> bool {
        self.network_failure_stage().is_some()
            || matches!(
                self,
                Self::SetupFailed
                    | Self::WorkspaceFailed
                    | Self::DockerToolingMissing
                    | Self::WorkspaceLaunchRefused
            )
    }

    fn flags(self) -> u16 {
        (u16::from(self.is_terminal()) * FLAG_TERMINAL)
            | (u16::from(self.is_failure()) * FLAG_FAILURE)
    }

    /// Monotonic progression rank used by the host vsock progress verifier.
    /// Confidential stages (`21..=26`) slot cleanly between `DisksAdmitted`
    /// and `RootMounted` without renumbering existing `1..=20` wire IDs.
    pub fn monotonic_rank(self) -> u16 {
        match self {
            Self::StateMounted => 10,
            Self::CgroupsReady => 20,
            Self::DisksAdmitted => 30,
            Self::ConfidentialInitVerified => 31,
            Self::ConfidentialKbsAttesting => 32,
            Self::ConfidentialStorageUnlocking => 33,
            Self::ConfidentialStorageFormatting => 34,
            Self::ConfidentialStorageMounted => 35,
            Self::ConfidentialImageVerifying => 36,
            Self::RootMounted => 40,
            Self::SetupHeaderReady => 50,
            Self::SetupContentReady => 60,
            Self::RootLayersReady => 70,
            Self::WorkspacePlanReady => 80,
            Self::OwnershipReady => 90,
            Self::ContainerControlReady => 100,
            Self::RootGenerationReady => 110,
            Self::PersistentLayoutReady => 120,
            Self::RuncLaunching => 130,
            Self::RuncRunning => 140,
            Self::WorkspaceRunning => 150,
            Self::DaemonStarted => 160,
            Self::SetupFailed => 170,
            Self::WorkspaceFailed => 180,
            Self::DockerToolingMissing => 190,
            Self::WorkspaceLaunchRefused => 200,
            other if other.network_failure_stage().is_some() => 180,
            other => {
                debug_assert!(
                    other.network_failure_stage().is_some(),
                    "unhandled stage {other:?}"
                );
                180
            }
        }
    }

    /// Closed snake_case boot phase token emitted by `pod-runtime` for live
    /// confidential startup progress in the dashboard and CLI (#76, #2321).
    pub fn confidential_boot_stage_token(self) -> Option<&'static str> {
        match self {
            Self::ConfidentialInitVerified => Some("confidential_vm_boot"),
            Self::ConfidentialKbsAttesting => Some("confidential_attestation"),
            Self::ConfidentialStorageUnlocking => Some("confidential_storage_unlock"),
            Self::ConfidentialStorageFormatting => Some("confidential_storage_format"),
            Self::ConfidentialStorageMounted | Self::ConfidentialImageVerifying => {
                Some("confidential_image_verify")
            }
            Self::RootMounted
            | Self::WorkspacePlanReady
            | Self::OwnershipReady
            | Self::ContainerControlReady
            | Self::RootGenerationReady
            | Self::PersistentLayoutReady
            | Self::RuncLaunching
            | Self::RuncRunning
            | Self::WorkspaceRunning
            | Self::DaemonStarted => Some("confidential_daemon_start"),
            _ => None,
        }
    }
}

impl TryFrom<u16> for GuestBootStage {
    type Error = ProgressError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::StateMounted),
            2 => Ok(Self::CgroupsReady),
            3 => Ok(Self::DisksAdmitted),
            4 => Ok(Self::RootMounted),
            5 => Ok(Self::SetupHeaderReady),
            6 => Ok(Self::SetupContentReady),
            7 => Ok(Self::RootLayersReady),
            8 => Ok(Self::WorkspacePlanReady),
            9 => Ok(Self::OwnershipReady),
            10 => Ok(Self::ContainerControlReady),
            11 => Ok(Self::RootGenerationReady),
            12 => Ok(Self::PersistentLayoutReady),
            13 => Ok(Self::RuncLaunching),
            14 => Ok(Self::RuncRunning),
            15 => Ok(Self::WorkspaceRunning),
            16 => Ok(Self::DaemonStarted),
            17 => Ok(Self::SetupFailed),
            18 => Ok(Self::WorkspaceFailed),
            19 => Ok(Self::DockerToolingMissing),
            20 => Ok(Self::WorkspaceLaunchRefused),
            21 => Ok(Self::ConfidentialInitVerified),
            22 => Ok(Self::ConfidentialKbsAttesting),
            23 => Ok(Self::ConfidentialStorageUnlocking),
            24 => Ok(Self::ConfidentialStorageFormatting),
            25 => Ok(Self::ConfidentialStorageMounted),
            26 => Ok(Self::ConfidentialImageVerifying),
            27 => Ok(Self::WorkspaceNetSeedFailed),
            28 => Ok(Self::WorkspaceNetTunOpenFailed),
            29 => Ok(Self::WorkspaceNetTunAttachFailed),
            30 => Ok(Self::WorkspaceNetLoopbackFailed),
            31 => Ok(Self::WorkspaceNetLinkFailed),
            32 => Ok(Self::WorkspaceNetAddressFailed),
            33 => Ok(Self::WorkspaceNetRouteFailed),
            34 => Ok(Self::WorkspaceNetIpvSixFailed),
            35 => Ok(Self::WorkspaceNetTopologyFailed),
            36 => Ok(Self::WorkspaceNetAsyncFailed),
            37 => Ok(Self::WorkspaceNetVsockFailed),
            38 => Ok(Self::WorkspaceNetCapsFailed),
            39 => Ok(Self::WorkspaceNetReadyFailed),
            40 => Ok(Self::WorkspaceNetPublishFailed),
            41 => Ok(Self::WorkspaceNetPeerFailed),
            42 => Ok(Self::WorkspaceNetHandshakeTimeout),
            43 => Ok(Self::WorkspaceNetHelloReadFailed),
            44 => Ok(Self::WorkspaceNetHelloAuthFailed),
            45 => Ok(Self::WorkspaceNetAckWriteFailed),
            46 => Ok(Self::WorkspaceNetReadyReadFailed),
            47 => Ok(Self::WorkspaceNetReadyAuthFailed),
            48 => Ok(Self::WorkspaceNetSessionFailed),
            49 => Ok(Self::WorkspaceNetTrustReadFailed),
            50 => Ok(Self::WorkspaceNetTrustAuthFailed),
            51 => Ok(Self::WorkspaceNetStartFailed),
            52 => Ok(Self::WorkspaceNetHostFailed),
            _ => Err(ProgressError::InvalidStage),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressRequest {
    pub vm_id: Uuid,
    pub generation: u64,
    pub challenge: [u8; PROGRESS_CHALLENGE_LEN],
}

impl ProgressRequest {
    pub fn encode(self) -> [u8; PROGRESS_REQUEST_LEN] {
        let mut bytes = [0_u8; PROGRESS_REQUEST_LEN];
        bytes[..8].copy_from_slice(REQUEST_MAGIC);
        bytes[8..24].copy_from_slice(self.vm_id.as_bytes());
        bytes[24..32].copy_from_slice(&self.generation.to_le_bytes());
        bytes[32..].copy_from_slice(&self.challenge);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProgressError> {
        if bytes.len() != PROGRESS_REQUEST_LEN {
            return Err(ProgressError::InvalidLength);
        }
        if &bytes[..8] != REQUEST_MAGIC {
            return Err(ProgressError::InvalidMagic);
        }
        let vm_id = Uuid::from_slice(&bytes[8..24]).map_err(|_| ProgressError::InvalidIdentity)?;
        let generation = u64::from_le_bytes(
            bytes[24..32]
                .try_into()
                .expect("fixed progress request generation"),
        );
        let challenge: [u8; PROGRESS_CHALLENGE_LEN] = bytes[32..]
            .try_into()
            .expect("fixed progress request challenge");
        if vm_id.is_nil() || generation == 0 || challenge.iter().all(|byte| *byte == 0) {
            return Err(ProgressError::InvalidIdentity);
        }
        Ok(Self {
            vm_id,
            generation,
            challenge,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressFrame {
    pub vm_id: Uuid,
    pub generation: u64,
    pub sequence: u64,
    pub stage: GuestBootStage,
}

impl ProgressFrame {
    pub fn encode(
        self,
        challenge: &[u8; PROGRESS_CHALLENGE_LEN],
        token: &str,
    ) -> Result<[u8; PROGRESS_FRAME_LEN], ProgressError> {
        validate_token(token)?;
        if self.vm_id.is_nil() || self.generation == 0 || self.sequence == 0 {
            return Err(ProgressError::InvalidIdentity);
        }
        let mut bytes = [0_u8; PROGRESS_FRAME_LEN];
        bytes[..8].copy_from_slice(FRAME_MAGIC);
        bytes[8..24].copy_from_slice(self.vm_id.as_bytes());
        bytes[24..32].copy_from_slice(&self.generation.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.sequence.to_le_bytes());
        bytes[40..42].copy_from_slice(&(self.stage as u16).to_le_bytes());
        bytes[42..44].copy_from_slice(&self.stage.flags().to_le_bytes());
        let tag = frame_tag(token, challenge, &bytes[..FRAME_AUTHENTICATED_LEN])?;
        bytes[FRAME_AUTHENTICATED_LEN..].copy_from_slice(&tag);
        Ok(bytes)
    }

    pub fn decode(
        bytes: &[u8],
        challenge: &[u8; PROGRESS_CHALLENGE_LEN],
        token: &str,
        expected_vm_id: Uuid,
        expected_generation: u64,
    ) -> Result<Self, ProgressError> {
        validate_token(token)?;
        if bytes.len() != PROGRESS_FRAME_LEN {
            return Err(ProgressError::InvalidLength);
        }
        if &bytes[..8] != FRAME_MAGIC {
            return Err(ProgressError::InvalidMagic);
        }
        let mut mac = frame_mac(token, challenge)?;
        mac.update(&bytes[..FRAME_AUTHENTICATED_LEN]);
        mac.verify_slice(&bytes[FRAME_AUTHENTICATED_LEN..])
            .map_err(|_| ProgressError::AuthenticationFailed)?;
        if bytes[44..FRAME_AUTHENTICATED_LEN]
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(ProgressError::InvalidFraming);
        }
        let vm_id = Uuid::from_slice(&bytes[8..24]).map_err(|_| ProgressError::InvalidIdentity)?;
        let generation = u64::from_le_bytes(
            bytes[24..32]
                .try_into()
                .expect("fixed progress frame generation"),
        );
        let sequence = u64::from_le_bytes(
            bytes[32..40]
                .try_into()
                .expect("fixed progress frame sequence"),
        );
        let stage = GuestBootStage::try_from(u16::from_le_bytes(
            bytes[40..42]
                .try_into()
                .expect("fixed progress frame stage"),
        ))?;
        let flags = u16::from_le_bytes(
            bytes[42..44]
                .try_into()
                .expect("fixed progress frame flags"),
        );
        if vm_id != expected_vm_id
            || generation != expected_generation
            || sequence == 0
            || flags != stage.flags()
        {
            return Err(ProgressError::InvalidIdentity);
        }
        Ok(Self {
            vm_id,
            generation,
            sequence,
            stage,
        })
    }
}

fn validate_token(token: &str) -> Result<(), ProgressError> {
    if !(TOKEN_MIN_LEN..=TOKEN_MAX_LEN).contains(&token.len())
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(ProgressError::InvalidToken);
    }
    Ok(())
}

fn frame_mac(
    token: &str,
    challenge: &[u8; PROGRESS_CHALLENGE_LEN],
) -> Result<HmacSha256, ProgressError> {
    let mut mac =
        HmacSha256::new_from_slice(token.as_bytes()).map_err(|_| ProgressError::InvalidToken)?;
    mac.update(FRAME_DOMAIN);
    mac.update(challenge);
    Ok(mac)
}

fn frame_tag(
    token: &str,
    challenge: &[u8; PROGRESS_CHALLENGE_LEN],
    frame: &[u8],
) -> Result<[u8; FRAME_TAG_LEN], ProgressError> {
    let mut mac = frame_mac(token, challenge)?;
    mac.update(frame);
    Ok(mac.finalize().into_bytes().into())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProgressError {
    #[error("guest progress message length is invalid")]
    InvalidLength,
    #[error("guest progress message magic is invalid")]
    InvalidMagic,
    #[error("guest progress message framing is invalid")]
    InvalidFraming,
    #[error("guest progress identity is invalid")]
    InvalidIdentity,
    #[error("guest progress stage is invalid")]
    InvalidStage,
    #[error("guest progress token is invalid")]
    InvalidToken,
    #[error("guest progress authentication failed")]
    AuthenticationFailed,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "guest-progress-test-token-0123456789abcdef";

    fn request() -> ProgressRequest {
        ProgressRequest {
            vm_id: Uuid::parse_str("12345678-1234-5678-9abc-def012345678").unwrap(),
            generation: 7,
            challenge: [0x5a; PROGRESS_CHALLENGE_LEN],
        }
    }

    #[test]
    fn request_and_authenticated_frame_round_trip_exactly() {
        let request = request();
        assert_eq!(ProgressRequest::decode(&request.encode()).unwrap(), request);
        let frame = ProgressFrame {
            vm_id: request.vm_id,
            generation: request.generation,
            sequence: 4,
            stage: GuestBootStage::WorkspaceRunning,
        };
        let encoded = frame.encode(&request.challenge, TOKEN).unwrap();
        assert_eq!(
            ProgressFrame::decode(
                &encoded,
                &request.challenge,
                TOKEN,
                request.vm_id,
                request.generation,
            )
            .unwrap(),
            frame
        );
    }

    #[test]
    fn frame_rejects_wrong_secret_challenge_generation_and_framing() {
        let request = request();
        let frame = ProgressFrame {
            vm_id: request.vm_id,
            generation: request.generation,
            sequence: 1,
            stage: GuestBootStage::RootMounted,
        };
        let encoded = frame.encode(&request.challenge, TOKEN).unwrap();
        for (token, challenge, generation) in [
            (
                "wrong-progress-test-token-0123456789abcdef",
                request.challenge,
                request.generation,
            ),
            (TOKEN, [0xa5; PROGRESS_CHALLENGE_LEN], request.generation),
            (TOKEN, request.challenge, request.generation + 1),
        ] {
            assert!(
                ProgressFrame::decode(&encoded, &challenge, token, request.vm_id, generation,)
                    .is_err()
            );
        }
        let mut corrupt = encoded;
        corrupt[50] = 1;
        assert!(
            ProgressFrame::decode(
                &corrupt,
                &request.challenge,
                TOKEN,
                request.vm_id,
                request.generation,
            )
            .is_err()
        );
    }

    #[test]
    fn persisted_stages_collapse_failures_to_a_small_allowlist() {
        assert_eq!(
            GuestBootStage::from_persisted("setup-tar-absolute-path"),
            Some(GuestBootStage::SetupFailed)
        );
        assert_eq!(
            GuestBootStage::from_persisted("workspace-readiness-timeout"),
            Some(GuestBootStage::WorkspaceFailed)
        );
        assert_eq!(GuestBootStage::from_persisted("arbitrary-guest-text"), None);
    }

    #[test]
    fn missing_docker_tooling_is_its_own_terminal_failure() {
        let stage = GuestBootStage::from_persisted("workspace-docker-tooling-missing");
        assert_eq!(stage, Some(GuestBootStage::DockerToolingMissing));
        let stage = stage.unwrap();
        assert!(stage.is_failure() && stage.is_terminal());
        assert_eq!(GuestBootStage::try_from(19).unwrap(), stage);
        assert_eq!(
            GuestBootStage::from_persisted("workspace-docker-root-failed"),
            Some(GuestBootStage::WorkspaceFailed)
        );
    }

    #[test]
    fn a_refused_launch_is_its_own_terminal_failure() {
        let stage = GuestBootStage::from_persisted("workspace-launch-refused");
        assert_eq!(stage, Some(GuestBootStage::WorkspaceLaunchRefused));
        let stage = stage.unwrap();
        assert!(stage.is_failure() && stage.is_terminal());
        assert_eq!(GuestBootStage::try_from(20).unwrap(), stage);
        assert_eq!(
            GuestBootStage::try_from(21).unwrap(),
            GuestBootStage::ConfidentialInitVerified
        );
        assert!(GuestBootStage::try_from(53).is_err());
        assert!(
            GuestBootStage::ConfidentialInitVerified.monotonic_rank()
                < GuestBootStage::ConfidentialKbsAttesting.monotonic_rank()
        );
        assert!(
            GuestBootStage::ConfidentialImageVerifying.monotonic_rank()
                < GuestBootStage::RootMounted.monotonic_rank()
        );
        assert!(
            GuestBootStage::WorkspaceNetTopologyFailed.monotonic_rank()
                > GuestBootStage::DaemonStarted.monotonic_rank()
        );
        assert_eq!(
            GuestBootStage::from_persisted("workspace-install-failed"),
            Some(GuestBootStage::WorkspaceFailed)
        );
    }

    #[test]
    fn network_agent_failure_stage_does_not_collapse_to_generic_workspace_failed() {
        let stage = GuestBootStage::from_persisted("workspace-net-topology-failed")
            .expect("known network agent failure stage");
        assert!(stage.is_failure() && stage.is_terminal());
        assert_ne!(stage, GuestBootStage::WorkspaceFailed);
        assert_eq!(
            stage.network_failure_stage(),
            Some("workspace-net-topology-failed")
        );
        let vm_id = Uuid::new_v4();
        let challenge = [0x42_u8; PROGRESS_CHALLENGE_LEN];
        let encoded = ProgressFrame {
            vm_id,
            generation: 5,
            sequence: 2,
            stage,
        }
        .encode(&challenge, TOKEN)
        .unwrap();
        let decoded = ProgressFrame::decode(&encoded, &challenge, TOKEN, vm_id, 5).unwrap();
        assert_eq!(decoded.stage, stage);
        assert_eq!(
            decoded.stage.network_failure_stage(),
            Some("workspace-net-topology-failed")
        );
    }
}
