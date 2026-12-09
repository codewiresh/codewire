//! `cw __confidential-kbs-request`: pinned-CA HTTPS JSON transport helper
//! invoked by `codewire-vmm-guest-probe` inside an AMD SEV-SNP guest (`For #76`).
//!
//! Why this exists: `codewire-vmm-guest-probe` stays strictly zero-`cc` on
//! `x86_64-unknown-linux-musl` so the static initramfs links with `rust-lld`
//! alone. Meanwhile, Trustee KBS wraps every secret in `ECDH-ES+A256KW` +
//! `A256GCM` JWE to `codewire-vmm-guest-probe`'s ephemeral P-256 private key in
//! guest RAM, so this helper handles only public RCAR JSON and JWE ciphertext
//! while pinning TLS exclusively to the measured `init_data` CA bundle.

use std::io::{self, Read as _, Write as _};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use reqwest::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use reqwest::{Certificate, Method};
use serde::{Deserialize, Serialize};

const MAX_REQUEST_STDIN_BYTES: u64 = 512 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;
const KBS_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct KbsProxyRequest {
    pub(crate) method: String,
    pub(crate) url: String,
    pub(crate) ca_pem: String,
    #[serde(default)]
    pub(crate) cookie: Option<String>,
    #[serde(default)]
    pub(crate) body: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct KbsProxyResponse {
    pub(crate) status: u16,
    pub(crate) cookie: Option<String>,
    pub(crate) body: String,
}

pub(crate) async fn run() -> Result<()> {
    let mut raw = Vec::new();
    io::stdin()
        .take(MAX_REQUEST_STDIN_BYTES + 1)
        .read_to_end(&mut raw)
        .context("read confidential KBS proxy request from stdin")?;
    ensure!(
        !raw.is_empty() && (raw.len() as u64) <= MAX_REQUEST_STDIN_BYTES,
        "confidential KBS proxy request is empty or exceeds {MAX_REQUEST_STDIN_BYTES} bytes"
    );
    let request: KbsProxyRequest =
        serde_json::from_slice(&raw).context("parse confidential KBS proxy request JSON")?;
    let response = execute_request(&request).await?;
    let encoded =
        serde_json::to_vec(&response).context("encode confidential KBS proxy response JSON")?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&encoded)
        .context("write confidential KBS proxy response to stdout")?;
    stdout
        .flush()
        .context("flush confidential KBS proxy stdout")
}

pub(crate) async fn execute_request(request: &KbsProxyRequest) -> Result<KbsProxyResponse> {
    ensure!(
        request.url.starts_with("https://"),
        "confidential KBS URL must use https://"
    );
    let method = match request.method.as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        other => anyhow::bail!("unsupported confidential KBS HTTP method {other:?}"),
    };
    let certs = Certificate::from_pem_bundle(request.ca_pem.as_bytes())
        .context("parse measured KBS CA certificate bundle")?;
    ensure!(
        !certs.is_empty(),
        "measured KBS CA certificate bundle is empty"
    );

    let mut builder = codewire_client::ClientConfig::new(&request.url)
        .context("validate confidential KBS URL")?
        .http_client_builder()
        .context("build confidential KBS HTTP client builder")?
        .tls_built_in_root_certs(false)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(KBS_HTTP_TIMEOUT);
    for cert in certs {
        builder = builder.add_root_certificate(cert);
    }
    let client = builder
        .build()
        .context("build pinned-CA confidential KBS HTTP client")?;

    let mut builder = client.request(method.clone(), &request.url);
    if let Some(cookie) = request.cookie.as_deref().filter(|v| !v.is_empty()) {
        builder = builder.header(COOKIE, cookie);
    }
    if method == Method::POST {
        builder = builder
            .header(CONTENT_TYPE, "application/json")
            .body(request.body.clone().unwrap_or_default());
    }

    let mut response = builder
        .send()
        .await
        .context("send HTTPS request to Trustee KBS")?;
    let status = response.status().as_u16();
    let cookie = extract_session_cookie(response.headers());

    let mut body_bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("read Trustee KBS HTTPS response body")?
    {
        ensure!(
            body_bytes.len().saturating_add(chunk.len()) <= MAX_RESPONSE_BODY_BYTES,
            "Trustee KBS response exceeds {MAX_RESPONSE_BODY_BYTES} bytes"
        );
        body_bytes.extend_from_slice(&chunk);
    }
    let body =
        String::from_utf8(body_bytes).context("Trustee KBS response body is not valid UTF-8")?;

    Ok(KbsProxyResponse {
        status,
        cookie,
        body,
    })
}

fn extract_session_cookie(headers: &reqwest::header::HeaderMap) -> Option<String> {
    for value in headers.get_all(SET_COOKIE) {
        if let Ok(text) = value.to_str() {
            let pair = text.split(';').next().unwrap_or("").trim();
            if !pair.is_empty() {
                return Some(pair.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_non_https_url_and_unsupported_methods() {
        let req = KbsProxyRequest {
            method: "POST".to_owned(),
            url: "http://127.0.0.1:8080/kbs/v0/auth".to_owned(),
            ca_pem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".to_owned(),
            cookie: None,
            body: Some("{}".to_owned()),
        };
        assert!(execute_request(&req).await.is_err());

        let bad_method = KbsProxyRequest {
            method: "DELETE".to_owned(),
            url: "https://127.0.0.1:8080/kbs/v0/auth".to_owned(),
            ca_pem: "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".to_owned(),
            cookie: None,
            body: None,
        };
        assert!(execute_request(&bad_method).await.is_err());
    }

    #[test]
    fn extracts_first_cookie_pair_stripping_attributes() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            SET_COOKIE,
            "kbs-session-id=abc123; HttpOnly; Secure; SameSite=Strict"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            extract_session_cookie(&headers).as_deref(),
            Some("kbs-session-id=abc123")
        );
    }
}
