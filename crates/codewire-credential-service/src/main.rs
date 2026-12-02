use codewire_credential_service::runtime::{
    CredentialServiceConfig, DEFAULT_LOG_FILTER, RuntimeError, harden_process, run,
};

#[tokio::main]
async fn main() -> std::process::ExitCode {
    // Keep the isolated service independent of shared SESSION_SECRET/DB
    // defaults. Structured diagnostics below contain closed failure classes,
    // and OTLP trace export joins when OTEL_EXPORTER_OTLP_ENDPOINT is set
    // (docs/CONFIGURATION.md, "Tracing").
    let otlp_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
    let tracing_guard = match codewire_server_core::obs::init_with_traces_for_service(
        "codewire-credential-service",
        otlp_endpoint.as_deref(),
        DEFAULT_LOG_FILTER,
    ) {
        Ok(guard) => guard,
        Err(_) => {
            codewire_server_core::obs::init_logs();
            tracing::error!("isolated credential service tracing setup failed");
            return std::process::ExitCode::FAILURE;
        }
    };
    let result = async {
        // Before any configuration, database or provider material: this
        // process is never dumpable and never writes a core file.
        harden_process()?;
        let config = CredentialServiceConfig::from_env()?;
        #[cfg(unix)]
        {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .map_err(|_| RuntimeError::Signal)?;
            let mut interrupt =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .map_err(|_| RuntimeError::Signal)?;
            run(config, async move {
                tokio::select! {
                    _ = terminate.recv() => Ok(()),
                    _ = interrupt.recv() => Ok(()),
                }
            })
            .await
        }
        #[cfg(not(unix))]
        run(config, async {
            tokio::signal::ctrl_c()
                .await
                .map_err(|_| RuntimeError::Signal)
        })
        .await
    }
    .await;
    let exit = match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(failure = %error, "isolated credential service stopped");
            std::process::ExitCode::FAILURE
        }
    };
    tracing_guard.shutdown().await;
    exit
}
