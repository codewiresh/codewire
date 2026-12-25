//! cw-kvm-device-plugin: hands the node's `/dev/kvm` (or `/dev/kvm` and
//! `/dev/sev` in `--sev-snp` mode) to Pods that request `codewire.sh/kvm` or
//! `codewire.sh/sev-snp`.

use std::num::NonZeroU16;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use codewire_kvm_device_plugin::{
    CONTAINER_DEVICE, Config, DeviceTarget, KUBELET_PLUGIN_DIR, SEV_CONTAINER_DEVICE,
    UFFD_CONTAINER_DEVICE, run,
};

#[derive(Parser)]
#[command(
    about = "Hands /dev/kvm (or /dev/kvm + /dev/sev with --sev-snp, or /dev/userfaultfd with --userfaultfd) to Pods"
)]
struct Args {
    /// How many Pods on this node may hold the advertised resource at once.
    #[arg(long)]
    devices: NonZeroU16,

    /// Advertise `codewire.sh/sev-snp` (both `/dev/kvm` and `/dev/sev`) instead
    /// of `codewire.sh/kvm`.
    #[arg(long, conflicts_with = "userfaultfd")]
    sev_snp: bool,

    /// Advertise `codewire.sh/userfaultfd` (`/dev/userfaultfd` only) instead
    /// of `codewire.sh/kvm`.
    #[arg(long, conflicts_with = "sev_snp")]
    userfaultfd: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let target = if args.sev_snp {
        DeviceTarget::SevSnp {
            kvm_device: CONTAINER_DEVICE.to_owned(),
            sev_device: SEV_CONTAINER_DEVICE.to_owned(),
        }
    } else if args.userfaultfd {
        DeviceTarget::Userfaultfd {
            uffd_device: UFFD_CONTAINER_DEVICE.to_owned(),
        }
    } else {
        DeviceTarget::Kvm {
            kvm_device: CONTAINER_DEVICE.to_owned(),
        }
    };
    let config = Config {
        plugin_dir: PathBuf::from(KUBELET_PLUGIN_DIR),
        target,
        devices: args.devices,
        poll: Duration::from_secs(5),
    };
    match run(config).await {
        Ok(never) => match never {},
        Err(error) => {
            tracing::error!(%error, "cw-kvm-device-plugin stopped");
            ExitCode::FAILURE
        }
    }
}
