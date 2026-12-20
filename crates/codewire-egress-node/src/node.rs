//! The node service (#4000): admission, the reporter and the supervisor in
//! one process, until a SIGTERM's drain has moved every sandbox.

use std::process::ExitCode;
use std::sync::Arc;

use codewire_confinement::spawn::OwnImage;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use crate::drain::drain_then_shut_down;
use crate::launch::ProcessLaunch;
use crate::orchestration::Orchestration;
use crate::reporter::Reporter;
use crate::settings::NodeSettings;
use crate::supervisor::{Signals, supervisor_with_platform_peers};

/// The guests' stream port, on the Pod network (`codewire-egress`, 8089/TCP).
pub const STREAM_PORT: u16 = 8089;
/// Admitted streams waiting for the supervisor.
const ADMITTED_QUEUE: usize = 64;

/// Runs the node service; returns when it has drained and shut down.
///
/// Only the unconfined supervisor reaches this function; confined children
/// (`crate::children::run_child`) never initialize an exporter and gain no
/// socket, thread or syscall (docs/CONFIGURATION.md, "Tracing").
pub fn run() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("cw-egress could not start its runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
        let tracing_guard = match codewire_server_core::obs::init_with_traces_for_service(
            "codewire-egress",
            otlp_endpoint.as_deref(),
            "info",
        ) {
            Ok(guard) => guard,
            Err(error) => {
                codewire_server_core::obs::init_logs();
                tracing::error!(%error, "cw-egress tracing setup failed");
                return ExitCode::FAILURE;
            }
        };
        let exit = start().await;
        tracing_guard.shutdown().await;
        exit
    })
}

async fn start() -> ExitCode {
    let settings = match NodeSettings::from_env() {
        Ok(settings) => settings,
        Err(error) => {
            tracing::error!(%error, "cw-egress refuses to start");
            return ExitCode::FAILURE;
        }
    };
    // Children start by descriptor from this image, opened before anything
    // could replace it.
    let image = match OwnImage::open() {
        Ok(image) => image,
        Err(error) => {
            tracing::error!(%error, "cw-egress could not open its own image");
            return ExitCode::FAILURE;
        }
    };
    serve(settings, image).await
}

async fn serve(settings: NodeSettings, image: OwnImage) -> ExitCode {
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(error) => {
            tracing::error!(%error, "cw-egress could not listen for SIGTERM");
            return ExitCode::FAILURE;
        }
    };
    let launch = match ProcessLaunch::new(image, settings.refused) {
        Ok(launch) => launch,
        Err(error) => {
            tracing::error!(%error, "cw-egress could not start the thread that starts its children");
            return ExitCode::FAILURE;
        }
    };
    let listener = match TcpListener::bind(("0.0.0.0", STREAM_PORT)).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%error, port = STREAM_PORT, "cw-egress could not listen for guest streams");
            return ExitCode::FAILURE;
        }
    };
    let orchestration = Arc::new(Orchestration {
        url: settings.orchestration_url,
        address: settings.orchestration_address.ip(),
        roots: settings.orchestration_roots,
        token_path: settings.node_token_path,
    });
    // Each front door's credential sessions come from orchestration (#4001).
    let launch = launch.with_front_door_sessions(Arc::clone(&orchestration) as _);
    let (reporter, reporting) = Reporter::start(Arc::clone(&orchestration));
    let signals = Signals::default();
    let (admitted, streams) = mpsc::channel(ADMITTED_QUEUE);
    // The drain stops admission first: the supervisor then returns once its
    // last pair is gone, or at the deadline.
    let admission = tokio::spawn(crate::admission::serve(
        listener,
        Arc::clone(&orchestration),
        reporter.clone(),
        admitted,
        signals.drain.clone(),
    ));
    tokio::spawn(drain_then_shut_down(
        signals.clone(),
        async move {
            terminate.recv().await;
        },
        settings.drain,
    ));
    tracing::info!(
        port = STREAM_PORT,
        oci_mirror_addr = settings.oci_mirror_addr.map(|addr| addr.to_string()),
        cache_addr = settings.cache_addr.map(|addr| addr.to_string()),
        "cw-egress serves guest streams"
    );
    let drained = supervisor_with_platform_peers(
        streams,
        signals,
        launch,
        Arc::clone(&orchestration),
        settings.oci_mirror_addr,
        settings.cache_addr,
    )
    .await;
    tracing::info!(
        moved_idle = drained.moved_idle,
        cut_at_deadline = drained.cut_at_deadline,
        "cw-egress drained"
    );
    admission.abort();
    drop(reporter);
    // The reporter flushes what its Pods left before it ends.
    let _ = reporting.await;
    ExitCode::SUCCESS
}
