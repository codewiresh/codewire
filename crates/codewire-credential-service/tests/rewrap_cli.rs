#![cfg(feature = "enrollment")]

use std::process::Command;

#[test]
fn rewrap_cli_refuses_extra_arguments_without_echoing_them() {
    let secret_sentinel = "secret-arg-sentinel-never-echoed";
    let output = Command::new(env!("CARGO_BIN_EXE_codewire-credential-service"))
        .args(["rewrap-keks", secret_sentinel])
        .env_clear()
        .output()
        .expect("spawn codewire-credential-service");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.is_empty());
    assert!(stderr.contains("usage: codewire-credential-service [rewrap-keks]"));
    assert!(!stderr.contains(secret_sentinel));
}

#[test]
fn rewrap_cli_fails_closed_on_missing_or_invalid_config_without_leaking_env() {
    let secret_sentinel = "synthetic-password-sentinel-never-logged";
    let output = Command::new(env!("CARGO_BIN_EXE_codewire-credential-service"))
        .arg("rewrap-keks")
        .env_clear()
        .env(
            "CREDENTIAL_DATABASE_URL",
            format!(
                "postgres://user:{secret_sentinel}@postgres.test:5432/codewire?sslmode=disable"
            ),
        )
        .output()
        .expect("spawn codewire-credential-service");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.is_empty());
    assert!(stderr.contains("credential-kek-rewrap failure_class=configuration-invalid"));
    assert!(!stderr.contains(secret_sentinel));
    assert!(!stdout.contains(secret_sentinel));
}
