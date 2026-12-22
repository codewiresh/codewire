use super::*;

fn ts(rfc3339: &str) -> OffsetDateTime {
    OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339).unwrap()
}

fn acme() -> OrganizationInfo {
    OrganizationInfo {
        name: "Acme".into(),
        slug: "acme".into(),
    }
}

#[test]
fn single_sandbox_email_matches_approved_wording_and_links_to_sandbox() {
    let email = restart_email(
        &acme(),
        &[RestartEvent {
            environment_id: "env-app-1".into(),
            environment_name: Some("app".into()),
            cause: RestartCause::RuntimeReplaced,
            restarted_at: ts("2026-11-22T11:00:51Z"),
        }],
        "https://app.codewire.test/",
    );

    assert_eq!(email.subject, "app restarted on its own");
    assert_eq!(email.heading, "app restarted on its own");
    let text = email.text();
    for expected in [
        "Your Sandbox app in Acme restarted at 11:00 UTC on 22 November because its runtime was replaced. Its files are safe, but programs that were running in it stopped, and they haven't been started again.",
        "Open app: https://app.codewire.test/acme/env-app-1/",
        "Sandbox: app (env-app-1)",
        "Organization: Acme",
        "Restarted: 22 Nov 2026, 11:00:51 UTC",
        "Why: its runtime was replaced",
        "You're getting this because you're an owner of Acme.",
    ] {
        assert!(
            text.contains(expected),
            "{expected:?} missing from:\n{text}"
        );
    }
    let html = email.html();
    assert!(html.contains(r#"<a href="https://app.codewire.test/acme/env-app-1/""#));
    assert!(!html.contains("codewire.sh"));
}

#[test]
fn all_four_causes_use_the_approved_plain_wording() {
    let cases = [
        (
            "pod_failed",
            RestartCause::PodFailed,
            "it stopped unexpectedly",
        ),
        (
            "runtime_replaced",
            RestartCause::RuntimeReplaced,
            "its runtime was replaced",
        ),
        (
            "node_lost",
            RestartCause::NodeLost,
            "the machine it ran on stopped responding, so it moved to another",
        ),
        (
            "configuration_changed",
            RestartCause::ConfigurationChanged,
            "its credentials or settings changed",
        ),
        (
            "platform_release",
            RestartCause::PlatformRelease,
            "a platform release updated its runtime",
        ),
        (
            "platform_restart",
            RestartCause::PlatformRestart,
            "the platform restarted it",
        ),
        (
            "connection_changed",
            RestartCause::ConnectionChanged,
            "a connection changed",
        ),
        (
            "daemon_restarted",
            RestartCause::DaemonRestarted,
            "the environment daemon restarted",
        ),
    ];
    for (raw, cause, phrase) in cases {
        assert_eq!(RestartCause::parse(raw), Some(cause));
        assert_eq!(cause.phrase(), phrase);
        let email = restart_email(
            &acme(),
            &[RestartEvent {
                environment_id: "env-1".into(),
                environment_name: Some("api".into()),
                cause,
                restarted_at: ts("2026-11-22T11:00:51Z"),
            }],
            "https://app.codewire.test",
        );
        let text = email.text();
        assert!(text.contains(&format!("because {phrase}.")));
        assert!(text.contains(&format!("Why: {phrase}\n")));
        if cause == RestartCause::NodeLost {
            assert!(
                text.contains("Its workspace disk and running programs were lost, and those programs haven't been started again."),
                "node_lost email must state plainly that the workspace disk was lost:\n{text}"
            );
            assert!(
                !text.contains("files are safe"),
                "node_lost email must not claim files are safe:\n{text}"
            );
        } else {
            assert!(
                text.contains("Its files are safe, but programs that were running in it stopped, and they haven't been started again."),
                "non-node_lost email must keep files-are-safe wording:\n{text}"
            );
        }
    }
    assert_eq!(RestartCause::parse("member_requested"), None);
}

#[test]
fn multi_sandbox_batch_lists_each_sandbox_and_links_to_organization() {
    let email = restart_email(
        &acme(),
        &[
            RestartEvent {
                environment_id: "env-1".into(),
                environment_name: Some("app".into()),
                cause: RestartCause::RuntimeReplaced,
                restarted_at: ts("2026-11-22T11:00:51Z"),
            },
            RestartEvent {
                environment_id: "env-2".into(),
                environment_name: Some("api".into()),
                cause: RestartCause::PodFailed,
                restarted_at: ts("2026-11-22T11:02:10Z"),
            },
            RestartEvent {
                environment_id: "env-3".into(),
                environment_name: None,
                cause: RestartCause::NodeLost,
                restarted_at: ts("2026-11-22T11:05:00Z"),
            },
        ],
        "https://app.codewire.test",
    );

    assert_eq!(email.subject, "3 Sandboxes in Acme restarted on their own");
    assert_eq!(email.heading, "3 Sandboxes in Acme restarted on their own");
    let text = email.text();
    for expected in [
        "3 Sandboxes in Acme restarted on their own. Programs that were running in them stopped and haven't been started again; any Sandbox whose machine stopped responding also lost its workspace disk.",
        "- app (env-1) — 22 Nov 2026, 11:00:51 UTC: its runtime was replaced",
        "- api (env-2) — 22 Nov 2026, 11:02:10 UTC: it stopped unexpectedly",
        "- env-3 — 22 Nov 2026, 11:05:00 UTC: the machine it ran on stopped responding, so it moved to another (workspace disk lost)",
        "Open Acme: https://app.codewire.test/acme/",
        "You're getting this because you're an owner of Acme.",
    ] {
        assert!(
            text.contains(expected),
            "{expected:?} missing from:\n{text}"
        );
    }
    assert!(
        !text.contains("Their files are safe"),
        "mixed batch containing node_lost must not claim all files are safe:\n{text}"
    );
}

#[test]
fn all_node_lost_batch_states_workspace_disks_were_lost() {
    let email = restart_email(
        &acme(),
        &[
            RestartEvent {
                environment_id: "env-1".into(),
                environment_name: Some("app".into()),
                cause: RestartCause::NodeLost,
                restarted_at: ts("2026-11-22T11:00:51Z"),
            },
            RestartEvent {
                environment_id: "env-2".into(),
                environment_name: Some("api".into()),
                cause: RestartCause::NodeLost,
                restarted_at: ts("2026-11-22T11:02:10Z"),
            },
        ],
        "https://app.codewire.test",
    );

    let text = email.text();
    assert!(
        text.contains("2 Sandboxes in Acme restarted on their own. Their workspace disks and running programs were lost, and those programs haven't been started again."),
        "{text}"
    );
    assert!(
        !text.contains("files are safe"),
        "all-node_lost batch must not claim files are safe:\n{text}"
    );
}

#[test]
fn repeated_restarts_of_one_sandbox_deduplicate_into_a_count() {
    let email = restart_email(
        &acme(),
        &[
            RestartEvent {
                environment_id: "env-1".into(),
                environment_name: Some("app".into()),
                cause: RestartCause::PodFailed,
                restarted_at: ts("2026-11-22T11:00:00Z"),
            },
            RestartEvent {
                environment_id: "env-1".into(),
                environment_name: Some("app".into()),
                cause: RestartCause::PodFailed,
                restarted_at: ts("2026-11-22T11:04:15Z"),
            },
            RestartEvent {
                environment_id: "env-1".into(),
                environment_name: Some("app".into()),
                cause: RestartCause::RuntimeReplaced,
                restarted_at: ts("2026-11-22T11:08:30Z"),
            },
        ],
        "https://app.codewire.test",
    );

    assert_eq!(email.subject, "app restarted on its own");
    let text = email.text();
    assert!(text.contains("restarted 3 times, most recently at 11:08 UTC on 22 November because its runtime was replaced."));
    assert!(text.contains("Restarts: 3\n"));
    assert!(text.contains("Last restarted: 22 Nov 2026, 11:08:30 UTC\n"));
    assert!(text.contains("Open app: https://app.codewire.test/acme/env-1/\n"));
}

#[test]
fn multiline_control_and_html_names_cannot_inject_headers_or_xss() {
    let hostile_org = OrganizationInfo {
        name: "<b>Acme</b> & Co\r\nBcc: eve@example.test\u{7}\u{202E}evil".into(),
        slug: "acme".into(),
    };
    let single = restart_email(
        &hostile_org,
        &[RestartEvent {
            environment_id: "env-1".into(),
            environment_name: Some(
                "<script>alert(1)</script>\r\nSubject: injected\u{2028}box".into(),
            ),
            cause: RestartCause::PodFailed,
            restarted_at: ts("2026-11-22T11:00:51Z"),
        }],
        "https://app.codewire.test",
    );
    let batch = restart_email(
        &hostile_org,
        &[
            RestartEvent {
                environment_id: "env-1".into(),
                environment_name: Some("<img src=x onerror=alert(1)>\nline2".into()),
                cause: RestartCause::PodFailed,
                restarted_at: ts("2026-11-22T11:00:51Z"),
            },
            RestartEvent {
                environment_id: "env-2".into(),
                environment_name: Some("worker".into()),
                cause: RestartCause::RuntimeReplaced,
                restarted_at: ts("2026-11-22T11:01:51Z"),
            },
        ],
        "https://app.codewire.test",
    );

    for email in [single, batch] {
        assert!(
            !email.subject.chars().any(char::is_control),
            "{}",
            email.subject
        );
        assert!(
            !email.heading.chars().any(char::is_control),
            "{}",
            email.heading
        );
        assert!(!email.subject.contains('\u{202E}'), "{}", email.subject);
        assert!(!email.subject.contains('\u{2028}'), "{}", email.subject);
        let html = email.html();
        assert!(!html.contains("<script>"), "{html}");
        assert!(!html.contains("<img "), "{html}");
        assert!(!html.contains("<b>Acme</b>"), "{html}");
        assert!(html.contains("&lt;b&gt;Acme&lt;/b&gt; &amp; Co"), "{html}");
    }
}

#[test]
fn long_names_are_truncated_and_unsafe_url_segments_fall_back() {
    let long = "x".repeat(200);
    let sanitized = sanitize_name(Some(&long)).unwrap();
    assert_eq!(sanitized.chars().count(), NAME_CHARS + 1);
    assert!(sanitized.ends_with('…'));

    assert_eq!(
        sandbox_url("https://app.codewire.test/", "acme", "env-1"),
        "https://app.codewire.test/acme/env-1/"
    );
    assert_eq!(
        sandbox_url("https://app.codewire.test/", "acme", "../admin"),
        "https://app.codewire.test/acme/"
    );
    assert_eq!(
        organization_url("https://app.codewire.test/", "bad/slug"),
        "https://app.codewire.test/dashboard/"
    );
}

#[test]
fn retry_delays_stop_at_max_attempts() {
    assert_eq!(retry_delay(1), Some(RETRY_DELAYS[0]));
    assert_eq!(retry_delay(2), Some(RETRY_DELAYS[1]));
    assert_eq!(retry_delay(MAX_ATTEMPTS), None);
    assert_eq!(retry_delay(MAX_ATTEMPTS + 1), None);
}
