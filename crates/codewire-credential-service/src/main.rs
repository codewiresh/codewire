use std::ffi::OsString;

use codewire_credential_service::runtime::{
    CredentialServiceConfig, DEFAULT_LOG_FILTER, RewrapCommandError, RewrapConfig, RuntimeError,
    harden_process, run, run_rewrap,
};

#[derive(Clone, Debug, Eq, PartialEq)]
enum CommandMode {
    Serve,
    RewrapKeks,
}

fn parse_command(args: impl IntoIterator<Item = OsString>) -> Result<CommandMode, ()> {
    let mut args = args.into_iter();
    match (args.next(), args.next()) {
        (None, None) => Ok(CommandMode::Serve),
        (Some(command), None) if command == "rewrap-keks" => Ok(CommandMode::RewrapKeks),
        _ => Err(()),
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match parse_command(std::env::args_os().skip(1)) {
        Ok(CommandMode::Serve) => serve().await,
        Ok(CommandMode::RewrapKeks) => rewrap_keks().await,
        Err(()) => {
            eprintln!("usage: codewire-credential-service [rewrap-keks]");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn rewrap_keks() -> std::process::ExitCode {
    // Before any configuration, database or OpenBao material: this process is
    // never dumpable and never writes a core file.
    if harden_process().is_err() {
        eprintln!("credential-kek-rewrap failure_class=hardening-unavailable");
        return std::process::ExitCode::FAILURE;
    }
    let config = match RewrapConfig::from_env() {
        Ok(config) => config,
        Err(_) => {
            eprintln!("credential-kek-rewrap failure_class=configuration-invalid");
            return std::process::ExitCode::FAILURE;
        }
    };
    match run_rewrap(config).await {
        Ok(report) => {
            println!("{}", report.format_json());
            std::process::ExitCode::SUCCESS
        }
        Err(RewrapCommandError::Incomplete(report)) => {
            println!("{}", report.format_json());
            eprintln!("credential-kek-rewrap failure_class=rewrap-incomplete");
            std::process::ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn serve() -> std::process::ExitCode {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_arguments_preserve_server_mode() {
        assert_eq!(parse_command(Vec::new()), Ok(CommandMode::Serve));
    }

    #[test]
    fn rewrap_requires_exact_single_subcommand_and_refuses_extra_args() {
        assert_eq!(
            parse_command([OsString::from("rewrap-keks")]),
            Ok(CommandMode::RewrapKeks)
        );
        for rejected in [
            vec!["unknown"],
            vec!["--help"],
            vec!["rewrap-keks", "extra"],
            vec!["rewrap-keks", "--dry-run"],
            vec!["rewrap-keks", "--verbose"],
        ] {
            assert_eq!(
                parse_command(rejected.into_iter().map(OsString::from)),
                Err(())
            );
        }
    }
}
