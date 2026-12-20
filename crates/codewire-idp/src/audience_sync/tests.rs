use std::time::Duration;

use super::*;

#[test]
fn config_parsing_enforces_all_or_nothing_and_redacts_secret() {
    let empty = AudienceSyncConfig::from_lookup(|_| None).unwrap();
    assert!(empty.is_none());

    let partial = AudienceSyncConfig::from_lookup(|k| match k {
        client::SYNC_ORIGIN_ENV => Some("https://cms.example.test".to_owned()),
        _ => None,
    });
    assert!(partial.is_err());

    let insecure = AudienceSyncConfig::new(
        "http://cms.example.test",
        "lim_sk_secret",
        "nl_codewire",
        Duration::from_secs(3600),
    );
    assert!(insecure.is_err());

    let path_inject = AudienceSyncConfig::new(
        "https://cms.example.test",
        "lim_sk_secret",
        "../other",
        Duration::from_secs(3600),
    );
    assert!(path_inject.is_err());

    // Reuses the existing blog/site Liminal key (`LIMINAL_ORIGIN` + `LIMINAL_API_KEY`).
    let valid_blog_key = AudienceSyncConfig::from_lookup(|k| match k {
        client::ORIGIN_ENV => Some("https://cms.example.test/".to_owned()),
        client::API_KEY_ENV => Some("lim_sk_existing_blog_key".to_owned()),
        client::NEWSLETTER_ID_ENV => Some("nl_codewire_updates".to_owned()),
        client::RECONCILE_INTERVAL_ENV => Some("3600".to_owned()),
        _ => None,
    })
    .unwrap()
    .expect("valid config with existing blog key");
    assert_eq!(valid_blog_key.origin, "https://cms.example.test");
    assert_eq!(valid_blog_key.newsletter_id, "nl_codewire_updates");
    assert_eq!(valid_blog_key.reconcile_interval, Duration::from_secs(3600));
    let debug = format!("{valid_blog_key:?}");
    assert!(!debug.contains("lim_sk_existing_blog_key"));
    assert!(debug.contains("[redacted]"));

    // Also supports explicit `LIMINAL_SYNC_*` overrides.
    let valid_override = AudienceSyncConfig::from_lookup(|k| match k {
        client::SYNC_ORIGIN_ENV => Some("https://sync.example.test".to_owned()),
        client::SYNC_API_KEY_ENV => Some("lim_nsk_override".to_owned()),
        client::NEWSLETTER_ID_ENV => Some("nl_codewire_updates".to_owned()),
        _ => None,
    })
    .unwrap()
    .expect("valid override config");
    assert_eq!(valid_override.origin, "https://sync.example.test");
}
