use super::*;

#[test]
fn passwd_verification_accepts_unique_upg_and_rejects_shared_gid_or_aliases() {
    let clean = "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\ntester:x:1001:1001::/home/tester:/bin/bash\n";
    assert_eq!(
        verify_passwd_records(clean, 1000, 1000).as_deref(),
        Some("user")
    );
    // Root UID or GID 0 is never a UPG.
    assert_eq!(verify_passwd_records(clean, 0, 0), None);
    assert_eq!(verify_passwd_records(clean, 1000, 0), None);

    // Another user sharing primary GID 1000 is refused.
    let shared_gid =
        "user:x:1000:1000::/home/user:/bin/bash\ntester:x:1001:1000::/home/tester:/bin/bash\n";
    assert_eq!(verify_passwd_records(shared_gid, 1000, 1000), None);

    // Another UID sharing the same username is refused.
    let dup_name =
        "user:x:1000:1000::/home/user:/bin/bash\nuser:x:1001:1001::/home/someone:/bin/bash\n";
    assert_eq!(verify_passwd_records(dup_name, 1000, 1000), None);

    // Duplicate UID is refused.
    let dup_uid =
        "user:x:1000:1000::/home/user:/bin/bash\ntester:x:1000:1000::/home/user:/bin/bash\n";
    assert_eq!(verify_passwd_records(dup_uid, 1000, 1000), None);

    // NIS compat wildcard line is refused.
    let nis = "user:x:1000:1000::/home/user:/bin/bash\n+::::::\n";
    assert_eq!(verify_passwd_records(nis, 1000, 1000), None);

    // Non-canonical leading zeros are refused.
    let leading_zero = "user:x:1000:01000::/home/user:/bin/bash\n";
    assert_eq!(verify_passwd_records(leading_zero, 1000, 1000), None);

    // Missing user fails closed.
    assert_eq!(verify_passwd_records(clean, 2000, 2000), None);
}

#[test]
fn group_verification_accepts_private_group_and_rejects_other_members_or_aliases() {
    assert!(verify_group_records(
        "root:x:0:\nuser:x:1000:\n",
        "user",
        1000
    ));
    assert!(verify_group_records(
        "root:x:0:\nuser:x:1000:user\n",
        "user",
        1000
    ));
    // Another member in gr_mem is refused.
    assert!(!verify_group_records("user:x:1000:tester\n", "user", 1000));
    assert!(!verify_group_records(
        "user:x:1000:user,tester\n",
        "user",
        1000
    ));
    // Split group lines with an extra member on the second line are refused.
    assert!(!verify_group_records(
        "user:x:1000:\nuser:x:1000:tester\n",
        "user",
        1000
    ));
    // Group name != username (e.g. staff, users) is refused.
    assert!(!verify_group_records("staff:x:20:\n", "user", 20));
    // Alias sharing the same GID with a different name is refused.
    assert!(!verify_group_records(
        "user:x:1000:\ndevs:x:1000:\n",
        "user",
        1000
    ));
    // Alias sharing the same name with a different GID is refused.
    assert!(!verify_group_records(
        "user:x:1000:\nuser:x:2000:\n",
        "user",
        1000
    ));
    // NIS wildcard line is refused.
    assert!(!verify_group_records("user:x:1000:\n+:::\n", "user", 1000));
    // Malformed line is refused.
    assert!(!verify_group_records("user:x:1000\n", "user", 1000));
    assert!(!verify_group_records(
        "user:x:1000:user:extra\n",
        "user",
        1000
    ));
}

#[test]
fn private_group_mode_predicate_covers_all_boundaries() {
    // Verified UPG 0775 owned by non-root user with no ACL is admitted.
    assert!(admitted_private_group_mode(
        true,
        1000,
        1000,
        0o775,
        1000,
        Some(1000),
        true
    ));
    // Extended POSIX ACL refuses 0775 even with verified UPG.
    assert!(!admitted_private_group_mode(
        true,
        1000,
        1000,
        0o775,
        1000,
        Some(1000),
        false
    ));
    // Shared group (dir_gid != upg_gid) or unverified UPG (None) is refused.
    assert!(!admitted_private_group_mode(
        true,
        1000,
        100,
        0o775,
        1000,
        Some(1000),
        true
    ));
    assert!(!admitted_private_group_mode(
        true, 1000, 1000, 0o775, 1000, None, true
    ));
    // World-writable 0777 is always refused.
    assert!(!admitted_private_group_mode(
        true,
        1000,
        1000,
        0o777,
        1000,
        Some(1000),
        true
    ));
    // Root-owned 0775 is always refused (whether caller is root or non-root).
    assert!(!admitted_private_group_mode(
        true,
        0,
        0,
        0o775,
        1000,
        Some(1000),
        true
    ));
    assert!(!admitted_private_group_mode(
        true,
        0,
        0,
        0o775,
        0,
        Some(0),
        true
    ));
    // Non-directory is refused.
    assert!(!admitted_private_group_mode(
        false,
        1000,
        1000,
        0o775,
        1000,
        Some(1000),
        true
    ));
}
