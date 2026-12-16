//! Pure-Rust JVM JKS v2 truststore generator and environment wiring (#7993).
//!
//! Java / JVM runtimes (including Gradle, Maven, Kotlin, and Scala) maintain a
//! binary truststore (`cacerts`) and ignore `SSL_CERT_DIR`,
//! `NODE_EXTRA_CA_CERTS`, and `REQUESTS_CA_BUNDLE`. This module builds a
//! standard JKS v2 trusted-certificate store (password `changeit`, SHA-1
//! integrity digest) directly from a PEM CA bundle without requiring `keytool`
//! or a preinstalled JDK.
//!
//! JKS v2 works on Java 8 through Java 25+ without `-Djavax.net.ssl.trustStoreType`
//! because Java 8 defaults to JKS and Java 9+ auto-detects JKS via
//! `keystore.type.compat=true`.

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha1::{Digest as _, Sha1};

#[cfg(target_os = "linux")]
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::io::{self, Write as _};
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_os = "linux")]
use codewire_daemon_proto::HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH;
#[cfg(target_os = "linux")]
use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fsync, open, openat, renameat, unlinkat};

#[cfg(target_os = "linux")]
use crate::config::Config;
#[cfg(target_os = "linux")]
use crate::execution::ProcessExecution;

/// Standard JVM `cacerts` truststore password.
pub const JAVA_TRUSTSTORE_PASSWORD: &str = "changeit";

/// Environment variable read by Java 8 through Java 25+ launchers and tools
/// (`java`, `javac`, `keytool`, Gradle wrapper/daemon, Maven, sbt).
pub const JAVA_TOOL_OPTIONS_ENV: &str = "JAVA_TOOL_OPTIONS";

/// System JDK `cacerts` path on Debian/Ubuntu images when OpenJDK is installed.
#[cfg(target_os = "linux")]
pub const SYSTEM_JAVA_CACERTS_PATH: &str = "/etc/ssl/certs/java/cacerts";

const JKS_MAGIC: u32 = 0xFEED_FEED;
const JKS_VERSION_2: u32 = 2;
const JKS_TAG_TRUSTED_CERT: u32 = 2;
const JKS_CERT_TYPE_X509: &str = "X.509";
/// Official OpenJDK JKS integrity-digest whitener (`JavaKeyStore.getPreKeyedHash`).
const JKS_WHITENER: &[u8] = b"Mighty Aphrodite";
const PEM_BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END_CERT: &str = "-----END CERTIFICATE-----";
/// Upper bound on a single certificate's DER encoding (64 KiB).
const MAX_SINGLE_CERT_DER_BYTES: usize = 64 * 1024;
/// Upper bound on total certificates packed into one truststore.
const MAX_TRUSTSTORE_CERTS: usize = 4096;

#[cfg(target_os = "linux")]
static NEXT_TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

/// Errors returned while constructing a JKS truststore.
#[derive(Debug, thiserror::Error)]
pub enum JavaTrustError {
    /// The input PEM bundle contained no valid X.509 certificates.
    #[error("PEM trust bundle contains no valid certificates")]
    EmptyBundle,
    /// A certificate or entry count exceeded JKS binary format limits.
    #[error("JKS format limit exceeded: {0}")]
    FormatLimit(&'static str),
}

/// Parse all valid `CERTIFICATE` PEM blocks from `pem_bundle` into deduplicated
/// DER-encoded certificates, preserving first-seen order.
///
/// Malformed or truncated PEM blocks are skipped so one broken image entry
/// never prevents trusting the remaining roots and the egress CA.
pub fn parse_pem_certificates(pem_bundle: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem_bundle);
    let mut certs = Vec::new();
    let mut seen = HashSet::new();
    let mut in_cert = false;
    let mut b64 = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == PEM_BEGIN_CERT {
            in_cert = true;
            b64.clear();
            continue;
        }
        if line == PEM_END_CERT {
            if in_cert {
                in_cert = false;
                if let Some(der) = decode_der_certificate(&b64)
                    && seen.insert(der.clone())
                {
                    certs.push(der);
                    if certs.len() >= MAX_TRUSTSTORE_CERTS {
                        break;
                    }
                }
                b64.clear();
            }
            continue;
        }
        if in_cert {
            // Strip any embedded whitespace inside base64 lines.
            for ch in line.chars() {
                if !ch.is_ascii_whitespace() {
                    b64.push(ch);
                }
            }
        }
    }

    certs
}

fn decode_der_certificate(b64: &str) -> Option<Vec<u8>> {
    if b64.is_empty() {
        return None;
    }
    let der = BASE64_STANDARD.decode(b64).ok()?;
    // Every X.509 certificate DER starts with an ASN.1 SEQUENCE tag (0x30)
    // and is at least 4 bytes long.
    if der.len() < 4 || der.len() > MAX_SINGLE_CERT_DER_BYTES || der[0] != 0x30 {
        return None;
    }
    Some(der)
}

/// Build a JKS v2 trusted-certificate store (password [`JAVA_TRUSTSTORE_PASSWORD`])
/// from a PEM bundle containing one or more certificates.
pub fn build_jks_from_pem(pem_bundle: &[u8]) -> Result<Vec<u8>, JavaTrustError> {
    let certs = parse_pem_certificates(pem_bundle);
    build_jks_from_der_certs(certs.iter().map(Vec::as_slice), JAVA_TRUSTSTORE_PASSWORD)
}

/// Build a JKS v2 trusted-certificate store from DER-encoded X.509 certificates
/// with the given `password`.
pub fn build_jks_from_der_certs<'a>(
    certs: impl IntoIterator<Item = &'a [u8]>,
    password: &str,
) -> Result<Vec<u8>, JavaTrustError> {
    let certs: Vec<&'a [u8]> = certs
        .into_iter()
        .filter(|der| der.len() >= 4 && der[0] == 0x30)
        .collect();
    if certs.is_empty() {
        return Err(JavaTrustError::EmptyBundle);
    }
    let count = u32::try_from(certs.len())
        .map_err(|_| JavaTrustError::FormatLimit("certificate count overflows u32"))?;

    let estimated_bytes = 12 + certs.iter().map(|c| 48 + c.len()).sum::<usize>() + 20;
    let mut out = Vec::with_capacity(estimated_bytes);
    out.extend_from_slice(&JKS_MAGIC.to_be_bytes());
    out.extend_from_slice(&JKS_VERSION_2.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());

    for (index, der) in certs.iter().enumerate() {
        let der_len = u32::try_from(der.len())
            .map_err(|_| JavaTrustError::FormatLimit("certificate length overflows u32"))?;
        let alias = format!("codewire-ca-{index:04}");
        out.extend_from_slice(&JKS_TAG_TRUSTED_CERT.to_be_bytes());
        write_jks_utf(&mut out, &alias)?;
        // Deterministic creation timestamp (Unix epoch 0) for reproducible output.
        out.extend_from_slice(&0i64.to_be_bytes());
        write_jks_utf(&mut out, JKS_CERT_TYPE_X509)?;
        out.extend_from_slice(&der_len.to_be_bytes());
        out.extend_from_slice(der);
    }

    let digest = compute_jks_digest(&out, password);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn write_jks_utf(out: &mut Vec<u8>, value: &str) -> Result<(), JavaTrustError> {
    let len = u16::try_from(value.len())
        .map_err(|_| JavaTrustError::FormatLimit("UTF-8 string length overflows u16"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn compute_jks_digest(body: &[u8], password: &str) -> [u8; 20] {
    let mut hasher = Sha1::new();
    for unit in password.encode_utf16() {
        hasher.update(unit.to_be_bytes());
    }
    hasher.update(JKS_WHITENER);
    hasher.update(body);
    hasher.finalize().into()
}

/// Compute the `JAVA_TOOL_OPTIONS` value pointing the JVM at `truststore_path`.
///
/// Returns `None` when `existing` already sets `javax.net.ssl.trustStore` so
/// user or image truststore overrides are preserved untouched. When `existing`
/// sets other JVM flags (such as `-Xmx2g`), appends the truststore properties
/// without clobbering them.
pub fn java_tool_options_value(existing: Option<&str>, truststore_path: &str) -> Option<String> {
    let suffix = format!(
        "-Djavax.net.ssl.trustStore={truststore_path} -Djavax.net.ssl.trustStorePassword={JAVA_TRUSTSTORE_PASSWORD}"
    );
    match existing.map(str::trim).filter(|value| !value.is_empty()) {
        Some(current) if has_custom_truststore_option(current) => None,
        Some(current) => Some(format!("{current} {suffix}")),
        None => Some(suffix),
    }
}

fn has_custom_truststore_option(options: &str) -> bool {
    options.split_whitespace().any(|token| {
        let trimmed = token.trim_matches(|ch| ch == '\'' || ch == '"');
        trimmed.starts_with("-Djavax.net.ssl.trustStore=")
            || trimmed == "-Djavax.net.ssl.trustStore"
    })
}

/// Best-effort synchronization of `/etc/ssl/certs/java/cacerts` inside a hosted
/// sandbox when a preinstalled JDK truststore exists and is writable.
///
/// Skips trusted hosts (`config.host.is_some()`), local VM `runc` daemons
/// (`ProcessExecution::Runc`), and unintercepted sandboxes so this never
/// mutates a host machine's system truststore.
#[cfg(target_os = "linux")]
pub(crate) fn sync_system_cacerts_for_config(config: &Config) {
    if config.host.is_some() || matches!(config.process_execution, ProcessExecution::Runc(_)) {
        return;
    }
    if !config
        .interception
        .as_ref()
        .is_some_and(codewire_access::Interception::hosted_ca_installed)
    {
        return;
    }
    sync_hosted_system_cacerts(Path::new(HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH));
}

/// Best-effort atomic copy of `source_cacerts` into `/etc/ssl/certs/java/cacerts`
/// if that system truststore already exists and is writable. Never fails
/// daemon startup or restore.
#[cfg(target_os = "linux")]
pub fn sync_hosted_system_cacerts(source_cacerts: &Path) {
    if let Err(error) = sync_system_cacerts_at(source_cacerts, Path::new(SYSTEM_JAVA_CACERTS_PATH))
    {
        tracing::debug!(
            source = %source_cacerts.display(),
            target = SYSTEM_JAVA_CACERTS_PATH,
            %error,
            "skipping system Java cacerts sync (absent or non-writable)"
        );
    }
}

#[cfg(target_os = "linux")]
fn sync_system_cacerts_at(source_cacerts: &Path, system_cacerts: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(system_cacerts) {
        Ok(meta) if meta.file_type().is_file() => meta,
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let bytes = fs::read(source_cacerts)?;
    if bytes.len() < 32 {
        return Ok(false);
    }
    if fs::read(system_cacerts).is_ok_and(|existing| existing == bytes) {
        return Ok(false);
    }
    let parent = system_cacerts.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "system cacerts has no parent")
    })?;
    let file_name = system_cacerts.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "system cacerts has no file name",
        )
    })?;
    let dir_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let nonce = NEXT_TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(
        ".{}.codewire-{}-{nonce}.tmp",
        file_name.to_string_lossy(),
        std::process::id()
    );
    let mode = Mode::from_raw_mode(meta.permissions().mode() & 0o777);
    let temp_fd = openat(
        &dir_fd,
        &temp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )?;
    let write_result = (|| -> io::Result<()> {
        let mut file = File::from(temp_fd);
        file.write_all(&bytes)?;
        file.flush()?;
        fchmod(&file, mode)?;
        fsync(&file)?;
        renameat(&dir_fd, &temp_name, &dir_fd, file_name)?;
        fsync(&dir_fd)?;
        Ok(())
    })();
    if let Err(error) = write_result {
        // Best-effort cleanup of the unpublished temporary file on failure.
        let _ = unlinkat(&dir_fd, &temp_name, AtFlags::empty());
        return Err(error);
    }
    tracing::info!(
        target = %system_cacerts.display(),
        "updated writable system Java cacerts with hosted egress CA"
    );
    Ok(true)
}

#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt as _;

#[cfg(test)]
mod tests;
