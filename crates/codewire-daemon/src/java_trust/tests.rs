use super::*;

fn pem_from_der(der: &[u8]) -> String {
    let encoded = BASE64_STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn read_be_u16(bytes: &[u8], offset: &mut usize) -> u16 {
    let value = u16::from_be_bytes(bytes[*offset..*offset + 2].try_into().unwrap());
    *offset += 2;
    value
}

fn read_be_u32(bytes: &[u8], offset: &mut usize) -> u32 {
    let value = u32::from_be_bytes(bytes[*offset..*offset + 4].try_into().unwrap());
    *offset += 4;
    value
}

fn read_be_i64(bytes: &[u8], offset: &mut usize) -> i64 {
    let value = i64::from_be_bytes(bytes[*offset..*offset + 8].try_into().unwrap());
    *offset += 8;
    value
}

fn read_jks_utf<'a>(bytes: &'a [u8], offset: &mut usize) -> &'a str {
    let len = usize::from(read_be_u16(bytes, offset));
    let s = std::str::from_utf8(&bytes[*offset..*offset + len]).unwrap();
    *offset += len;
    s
}

#[test]
fn builds_valid_jks_v2_structure_and_sha1_integrity_digest() {
    let cert_a = vec![0x30, 0x82, 0x01, 0x0a, 0xaa, 0xbb, 0xcc];
    let cert_b = vec![0x30, 0x82, 0x01, 0x0b, 0x11, 0x22, 0x33, 0x44];
    let pem = format!("{}{}", pem_from_der(&cert_a), pem_from_der(&cert_b));

    let jks = build_jks_from_pem(pem.as_bytes()).unwrap();
    assert!(jks.len() > 32);

    let (body, trailing_digest) = jks.split_at(jks.len() - 20);
    let expected_digest = compute_jks_digest(body, JAVA_TRUSTSTORE_PASSWORD);
    assert_eq!(trailing_digest, expected_digest);
    assert_ne!(trailing_digest, compute_jks_digest(body, "wrong-password"));

    let mut offset = 0;
    assert_eq!(read_be_u32(body, &mut offset), JKS_MAGIC);
    assert_eq!(read_be_u32(body, &mut offset), JKS_VERSION_2);
    assert_eq!(read_be_u32(body, &mut offset), 2);

    for (index, expected_der) in [&cert_a, &cert_b].into_iter().enumerate() {
        assert_eq!(read_be_u32(body, &mut offset), JKS_TAG_TRUSTED_CERT);
        assert_eq!(
            read_jks_utf(body, &mut offset),
            format!("codewire-ca-{index:04}")
        );
        assert_eq!(read_be_i64(body, &mut offset), 0);
        assert_eq!(read_jks_utf(body, &mut offset), JKS_CERT_TYPE_X509);
        let cert_len = usize::try_from(read_be_u32(body, &mut offset)).unwrap();
        assert_eq!(&body[offset..offset + cert_len], expected_der.as_slice());
        offset += cert_len;
    }
    assert_eq!(offset, body.len());
}

#[test]
fn deduplicates_identical_certs_and_skips_malformed_pem_blocks() {
    let valid_a = vec![0x30, 0x03, 0x01, 0x02, 0x03];
    let valid_b = vec![0x30, 0x03, 0x04, 0x05, 0x06];
    let not_sequence = vec![0x04, 0x03, 0x01, 0x02, 0x03];
    let bundle = format!(
        "# comment header\r\n\
         {a}\
         -----BEGIN CERTIFICATE-----\n\
         !!!not-valid-base64!!!\n\
         -----END CERTIFICATE-----\n\
         {not_seq}\
         {a_dup}\
         -----BEGIN CERTIFICATE-----\n\
         MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n\
         # truncated without END marker\n\
         {b}",
        a = pem_from_der(&valid_a),
        not_seq = pem_from_der(&not_sequence),
        a_dup = pem_from_der(&valid_a),
        b = pem_from_der(&valid_b),
    );

    let parsed = parse_pem_certificates(bundle.as_bytes());
    assert_eq!(parsed, vec![valid_a, valid_b]);
    let jks = build_jks_from_pem(bundle.as_bytes()).unwrap();
    let mut offset = 8;
    assert_eq!(read_be_u32(&jks, &mut offset), 2);
}

#[test]
fn rejects_empty_or_all_malformed_pem_bundles() {
    assert!(matches!(
        build_jks_from_pem(b""),
        Err(JavaTrustError::EmptyBundle)
    ));
    assert!(matches!(
        build_jks_from_pem(b"# comment-only no CA\n"),
        Err(JavaTrustError::EmptyBundle)
    ));
    assert!(matches!(
        build_jks_from_pem(
            b"-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n"
        ),
        Err(JavaTrustError::EmptyBundle)
    ));
}

#[test]
fn java_tool_options_sets_default_appends_user_flags_and_preserves_custom_truststore() {
    let path = "/codewire/run/egress-trust/cacerts.jks";
    assert_eq!(
        java_tool_options_value(None, path).as_deref(),
        Some(
            "-Djavax.net.ssl.trustStore=/codewire/run/egress-trust/cacerts.jks \
             -Djavax.net.ssl.trustStorePassword=changeit"
        )
    );
    assert_eq!(
        java_tool_options_value(Some("   "), path).as_deref(),
        Some(
            "-Djavax.net.ssl.trustStore=/codewire/run/egress-trust/cacerts.jks \
             -Djavax.net.ssl.trustStorePassword=changeit"
        )
    );
    assert_eq!(
        java_tool_options_value(Some("-Xmx2g -Dfile.encoding=UTF-8"), path).as_deref(),
        Some(
            "-Xmx2g -Dfile.encoding=UTF-8 \
             -Djavax.net.ssl.trustStore=/codewire/run/egress-trust/cacerts.jks \
             -Djavax.net.ssl.trustStorePassword=changeit"
        )
    );
    assert_eq!(
        java_tool_options_value(Some("-Djavax.net.ssl.trustStore=/opt/corp.jks"), path),
        None
    );
    assert_eq!(
        java_tool_options_value(
            Some("-Xmx1g \"-Djavax.net.ssl.trustStore=/opt/corp.jks\""),
            path
        ),
        None
    );
}

#[cfg(target_os = "linux")]
#[test]
fn system_cacerts_sync_updates_writable_file_and_skips_missing_or_symlink() {
    let temp = tempfile::tempdir().unwrap();
    let cert_a = vec![0x30, 0x82, 0x01, 0x01, 0xaa];
    let cert_b = vec![0x30, 0x82, 0x01, 0x02, 0xbb];
    let jks_a = build_jks_from_der_certs([cert_a.as_slice()], JAVA_TRUSTSTORE_PASSWORD).unwrap();
    let jks_b = build_jks_from_der_certs([cert_b.as_slice()], JAVA_TRUSTSTORE_PASSWORD).unwrap();

    let source = temp.path().join("cacerts.jks");
    fs::write(&source, &jks_a).unwrap();

    // Missing system cacerts is skipped (never created).
    let missing = temp.path().join("missing-cacerts");
    assert!(!sync_system_cacerts_at(&source, &missing).unwrap());
    assert!(!missing.exists());

    // Symlink in place of system cacerts is never followed.
    let outside = temp.path().join("outside");
    fs::write(&outside, b"keep").unwrap();
    let link = temp.path().join("link-cacerts");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    assert!(!sync_system_cacerts_at(&source, &link).unwrap());
    assert_eq!(fs::read(&outside).unwrap(), b"keep");

    // Existing regular file is atomically updated, idempotent, and rotates cleanly.
    let system_cacerts = temp.path().join("cacerts");
    fs::write(&system_cacerts, b"old-cacerts").unwrap();
    fs::set_permissions(&system_cacerts, fs::Permissions::from_mode(0o644)).unwrap();

    assert!(sync_system_cacerts_at(&source, &system_cacerts).unwrap());
    assert_eq!(fs::read(&system_cacerts).unwrap(), jks_a);
    assert_eq!(
        fs::metadata(&system_cacerts).unwrap().permissions().mode() & 0o777,
        0o644
    );
    // Second call with identical contents is a no-op.
    assert!(!sync_system_cacerts_at(&source, &system_cacerts).unwrap());

    // Rotation replaces contents atomically.
    fs::write(&source, &jks_b).unwrap();
    assert!(sync_system_cacerts_at(&source, &system_cacerts).unwrap());
    assert_eq!(fs::read(&system_cacerts).unwrap(), jks_b);
}

#[test]
fn real_keytool_accepts_generated_jks_from_system_bundle_when_available() {
    let system_bundle = std::path::Path::new("/etc/ssl/certs/ca-certificates.crt");
    if !system_bundle.is_file() {
        return;
    }
    let keytool = std::process::Command::new("keytool")
        .arg("-help")
        .output()
        .ok();
    if !keytool.is_some_and(|out| out.status.success()) {
        return;
    }

    let pem = std::fs::read(system_bundle).unwrap();
    let expected_count = parse_pem_certificates(&pem).len();
    assert!(expected_count > 0);
    let jks = build_jks_from_pem(&pem).unwrap();

    let temp = tempfile::tempdir().unwrap();
    let jks_path = temp.path().join("cacerts.jks");
    std::fs::write(&jks_path, &jks).unwrap();

    let output = std::process::Command::new("keytool")
        .args(["-list", "-keystore"])
        .arg(&jks_path)
        .args(["-storepass", JAVA_TRUSTSTORE_PASSWORD])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "keytool rejected generated JKS:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!("Your keystore contains {expected_count} entries")),
        "unexpected keytool output:\n{stdout}"
    );
}
