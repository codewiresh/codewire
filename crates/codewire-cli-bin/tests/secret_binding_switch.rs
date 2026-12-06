//! The built `cw` with host-bound secrets enabled
//! (`codewire_access::HOST_BOUND_SECRETS == true`, #4003): `cw secrets presets`
//! renders the checked-in preset table offline in text and JSON, and invalid
//! binding flags are refused locally before anything reaches a store or server.
#![cfg(any(target_os = "linux", target_os = "macos"))]
// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Router, body::Bytes, extract::State};

const OFF_SENTENCE: &str = "ending a secret only to its hosts isn't available yet";

/// Records every request and answers none of them.
async fn platform(
    State(paths): State<Arc<Mutex<Vec<String>>>>,
    uri: Uri,
    _body: Bytes,
) -> Response {
    paths.lock().unwrap().push(uri.path().to_owned());
    StatusCode::NOT_IMPLEMENTED.into_response()
}

async fn cw(root: &Path, url: &str, args: &[&str]) -> Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_cw"));
    command
        .env_clear()
        .env("HOME", root)
        .env("CW_CONFIG_DIR", root.join("config"))
        .env("CW_MESH_DATA_DIR", root.join("mesh"))
        .env("NO_COLOR", "1")
        .env("CODEWIRE_API_KEY", "cw_synthetic_switch_key")
        .current_dir(root)
        .args(["--server", url])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    tokio::time::timeout(
        Duration::from_secs(60),
        command.spawn().unwrap().wait_with_output(),
    )
    .await
    .expect("cw timed out")
    .unwrap()
}

#[tokio::test]
async fn presets_succeed_offline_and_binding_flags_are_enabled() {
    let paths = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(platform).with_state(paths.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let root = tempfile::tempdir().unwrap();

    // `cw secrets presets` works offline in both text and JSON modes.
    let text = cw(root.path(), &url, &["secrets", "presets"]).await;
    assert_eq!(
        text.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&text.stderr)
    );
    let stdout = String::from_utf8_lossy(&text.stdout);
    for preset in ["huggingface", "linear", "stripe"] {
        assert!(stdout.contains(preset), "missing {preset} in:\n{stdout}");
    }

    let json = cw(
        root.path(),
        &url,
        &["secrets", "presets", "--output", "json"],
    )
    .await;
    assert_eq!(
        json.status.code(),
        Some(0),
        "{:?}",
        String::from_utf8_lossy(&json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let names: Vec<&str> = parsed
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["huggingface", "linear", "stripe"]);

    // Binding flags are no longer refused by the off switch; invalid bindings
    // still fail locally before any network request or local authority start.
    for args in [
        &[
            "--local",
            "secrets",
            "--user",
            "set",
            "FANCY_TOKEN",
            "--host",
            "*.fancy.com",
        ][..],
        &[
            "--local",
            "secrets",
            "--user",
            "set",
            "FANCY_TOKEN",
            "--host",
            "api.openai.com",
        ],
        &[
            "--local",
            "secrets",
            "--user",
            "set",
            "FANCY_TOKEN",
            "--preset",
            "nonexistent-preset",
        ],
    ] {
        let output = cw(root.path(), &url, args).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            !stderr.contains(OFF_SENTENCE),
            "{args:?} hit the disabled switch: {stderr}"
        );
    }

    assert_eq!(*paths.lock().unwrap(), Vec::<String>::new());
    assert!(!root.path().join(".codewire/credentials-v1").exists());
    server.abort();
}
