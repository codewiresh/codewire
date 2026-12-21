//! An image named by digest whose content is already in the content store,
//! resolved without the registry (#4968). A tag can move, so only a digest is
//! taken from the store; anything missing or unclear gives `None`, and the
//! caller asks the registry, which fetches only what is missing.

use serde::Deserialize;

use super::{ContentStore, OciArchitecture, RegistryReference, ResolvedDescriptor, ResolvedImage};
use crate::supervisor_metadata::oci::{
    MAXIMUM_DOCUMENT_BYTES, is_index_media_type, is_manifest_media_type,
};

/// The image `reference` names, with its index, manifest, config, and diff_id
/// list verified in `store` without re-hashing every compressed layer blob.
/// Used when an admitted shared image disk already holds the unpacked layers.
pub fn cached_digest_image_metadata(
    reference: &RegistryReference,
    size: u64,
    architecture: OciArchitecture,
    store: &ContentStore,
) -> Option<ResolvedImage> {
    let digest = reference.digest()?;
    let document = store.read_blob(digest, size, MAXIMUM_DOCUMENT_BYTES).ok()?;
    let source = ResolvedDescriptor {
        media_type: document_media_type(&document)?,
        digest: digest.clone(),
        size,
    };
    ResolvedImage::from_cached_source_metadata(
        reference.original().to_owned(),
        architecture,
        source,
        store,
    )
    .ok()
}

/// The image `reference` names, read from `store` alone. `reference` must be
/// a digest and `size` that document's size as the supervisor recorded it;
/// the document, the manifest it selects for `architecture`, the config and
/// every layer must be stored and verified, as a pinned image is.
pub fn cached_digest_image(
    reference: &RegistryReference,
    size: u64,
    architecture: OciArchitecture,
    store: &ContentStore,
) -> Option<ResolvedImage> {
    let image = cached_digest_image_metadata(reference, size, architecture, store)?;
    image.verify_cached(store).ok()?;
    Some(image)
}

/// The media type a stored index or manifest names for itself. A document
/// that names none, or another type, is not taken from the store: the
/// registry's answer says what it is.
fn document_media_type(document: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Named {
        #[serde(rename = "mediaType")]
        media_type: Option<String>,
    }
    let media_type = serde_json::from_slice::<Named>(document).ok()?.media_type?;
    (is_index_media_type(&media_type) || is_manifest_media_type(&media_type)).then_some(media_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_index_or_manifest_that_names_itself_is_taken() {
        for (document, expected) in [
            (
                r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}"#,
                Some("application/vnd.oci.image.index.v1+json"),
            ),
            (
                r#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}"#,
                Some("application/vnd.docker.distribution.manifest.v2+json"),
            ),
            (r#"{"schemaVersion":2,"manifests":[]}"#, None),
            (
                r#"{"mediaType":"application/vnd.oci.image.config.v1+json"}"#,
                None,
            ),
            ("not json", None),
        ] {
            assert_eq!(
                document_media_type(document.as_bytes()).as_deref(),
                expected,
                "{document}"
            );
        }
    }

    #[tokio::test]
    async fn metadata_lookup_resolves_without_compressed_layer_blobs_while_full_lookup_requires_them()
     {
        use crate::oci::Sha256Digest;
        use crate::socket_dir::PrivateRoot;
        use crate::supervisor_metadata::oci::{OCI_CONFIG, OCI_LAYER_GZIP, OCI_MANIFEST};
        use sha2::{Digest as _, Sha256};

        let digest = |bytes: &[u8]| {
            Sha256Digest::parse(&format!("sha256:{:x}", Sha256::digest(bytes))).unwrap()
        };

        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let root = PrivateRoot::open(dir.path()).unwrap();
        let store = ContentStore::create(&root).unwrap();

        let arch = OciArchitecture::native().unwrap();
        let layer_bytes = b"compressed layer never stored when shared image disk is already built";
        let layer_digest = digest(layer_bytes);
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": arch.as_str(),
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [digest(b"unpacked").as_str()]},
        }))
        .unwrap();
        let config_digest = digest(&config);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_digest.as_str(),
                "size": config.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_GZIP,
                "digest": layer_digest.as_str(),
                "size": layer_bytes.len(),
            }],
        }))
        .unwrap();
        let manifest_digest = digest(&manifest);

        store
            .admit_bytes(&manifest_digest, bytes::Bytes::from(manifest.clone()))
            .await
            .unwrap();
        store
            .admit_bytes(&config_digest, bytes::Bytes::from(config))
            .await
            .unwrap();

        let reference =
            RegistryReference::parse(&format!("ghcr.io/codewire/test@{manifest_digest}")).unwrap();
        let size = u64::try_from(manifest.len()).unwrap();

        let meta = cached_digest_image_metadata(&reference, size, arch, &store)
            .expect("metadata lookup should succeed without layer blobs");
        assert_eq!(meta.manifest.digest, manifest_digest);
        assert_eq!(meta.layers.len(), 1);
        assert!(
            cached_digest_image(&reference, size, arch, &store).is_none(),
            "full cached lookup must still require layer blobs"
        );
    }
}
