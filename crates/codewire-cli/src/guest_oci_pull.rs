//! `cw __guest-oci-pull`: runs inside the isolated Phase 1 arbitrary-OCI
//! pull+unpack KVM VM (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
//!
//! Opens the guest's `cwegress0` TUN, authenticates a `StreamPurpose::ImagePull`
//! stream to `cw-egress` (passing the full Pod lockdown self-check), streams
//! and verifies the OCI image directly onto the staging `image.raw` mount using
//! a single transient layer scratch file, then tears down the egress stream.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use clap::Args;
use codewire_local_vmm::oci::streaming_pull::{
    ErofsPullOptions, ErofsUploadTarget, OciPullAuth, StreamingPullLimits,
    pull_and_unpack_image_disk_with_erofs,
};
use codewire_vmm_guest_probe::erofs_layer::{ErofsUploadKey, is_valid_layer_digest};
use codewire_vmm_guest_probe::image_disk::parse_build_id_hex;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub(crate) struct GuestOciPullArgs {
    /// Canonical or short OCI image reference to pull.
    #[arg(long)]
    image: String,
    /// Mounted staging ext4 directory (`CWIMAGE1`).
    #[arg(long)]
    image_dir: PathBuf,
    /// Deprecated no-op path kept for compatibility with older guest-probe callers.
    #[arg(long)]
    scratch_file: Option<PathBuf>,
    /// 32-hex host-chosen build id stamped into the completion marker.
    #[arg(long)]
    build_id: String,
    /// `cw-egress` stream listener address (`IPv4:port`).
    #[arg(long)]
    egress_stream_addr: SocketAddrV4,
    /// Path to the Pod's projected egress token file.
    #[arg(long)]
    egress_token_file: PathBuf,
    /// Pod UID matching the reviewed egress token.
    #[arg(long)]
    pod_uid: Uuid,
    /// Cluster DNS IPv4 address for the lockdown self-check.
    #[arg(long)]
    cluster_dns_ip: Option<Ipv4Addr>,
    /// Optional literal IPv4:port of the in-cluster pull-through OCI mirror
    /// used strictly for unauthenticated allowlisted public registries.
    #[arg(long)]
    oci_mirror_addr: Option<SocketAddrV4>,
    /// Optional non-secret username for a bound private registry credential (#5967).
    #[arg(long)]
    registry_username: Option<String>,
    /// Optional path to a private file containing only the static `cwp1_` placeholder (#5967).
    #[arg(long)]
    registry_placeholder_file: Option<PathBuf>,
    /// Optional path to the DER-encoded interception CA certificate for private registry pull (#5967).
    #[arg(long)]
    registry_ca_der_file: Option<PathBuf>,
    /// Optional path to the session-scoped 64-hex HMAC key for uploading
    /// per-layer `.erofs` blobs to the host over vsock (`For #8109`, Wave 1B 3b).
    #[arg(long)]
    erofs_upload_key_file: Option<PathBuf>,
    /// Optional path to a newline-delimited list of 64-hex EROFS layer keys
    /// already cached on the host (skipped during pull).
    #[arg(long)]
    cached_erofs_layers_file: Option<PathBuf>,
}

pub(crate) async fn run(args: GuestOciPullArgs) -> Result<()> {
    let build_id = parse_build_id_hex(&args.build_id).ok_or_else(|| {
        anyhow::anyhow!("invalid --build-id: expected 32 lowercase hex characters")
    })?;

    let pull_auth = match (args.registry_username, args.registry_placeholder_file) {
        (Some(username), Some(placeholder_file)) => {
            let raw = std::fs::read_to_string(&placeholder_file)
                .context("read private registry placeholder file")?;
            let placeholder = codewire_access::RegistryPlaceholder::parse(raw.trim())
                .context("validate private registry placeholder")?;
            let extra_ca_der = args
                .registry_ca_der_file
                .as_ref()
                .map(|path| std::fs::read(path).context("read private registry CA file"))
                .transpose()?;
            Some(OciPullAuth {
                username,
                secret: Zeroizing::new(placeholder.as_str().to_owned()),
                extra_ca_der,
            })
        }
        (None, None) => None,
        _ => {
            anyhow::bail!(
                "--registry-username and --registry-placeholder-file must be supplied together"
            );
        }
    };

    let erofs_options = if let Some(key_file) = args.erofs_upload_key_file.as_ref() {
        let key_hex = std::fs::read_to_string(key_file).context("read EROFS upload key file")?;
        let upload_key =
            ErofsUploadKey::from_hex(key_hex.trim()).context("validate EROFS upload key")?;
        let mut cached_layers = std::collections::BTreeSet::new();
        if let Some(cached_file) = args.cached_erofs_layers_file.as_ref()
            && let Ok(raw) = std::fs::read_to_string(cached_file)
        {
            for line in raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
                if is_valid_layer_digest(line) {
                    cached_layers.insert(line.to_owned());
                }
            }
        }
        Some(ErofsPullOptions {
            upload_key,
            cached_layers,
            target: ErofsUploadTarget::default(),
        })
    } else {
        None
    };

    let egress = crate::hosted_egress::start_image_pull(
        args.egress_stream_addr,
        args.egress_token_file,
        args.pod_uid,
        args.cluster_dns_ip,
    )
    .await
    .context("establish image-pull egress tunnel")?;

    let result = pull_and_unpack_image_disk_with_erofs(
        &args.image,
        &args.image_dir,
        build_id,
        StreamingPullLimits::HOSTED_DEFAULT,
        pull_auth,
        args.oci_mirror_addr,
        erofs_options,
    )
    .await;

    egress.stop_stream();

    let pulled = result.context("pull and unpack OCI image onto staging disk")?;
    eprintln!(
        "guest-oci-pull: unpacked {} (sha256:{}) layers={} compressed={}B uncompressed={}B disk_id={}",
        pulled.canonical_reference,
        pulled.manifest_sha256,
        pulled.layer_count,
        pulled.total_compressed_bytes,
        pulled.total_uncompressed_bytes,
        pulled.image_disk_id,
    );
    Ok(())
}
