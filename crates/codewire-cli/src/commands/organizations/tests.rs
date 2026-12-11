//! `cw org` membership and invitation commands against a synthetic platform
//! (#3840, #3847): accepting by invitation id, never a token; listing and
//! removing members; and the inviter's report of the invitation email.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use codewire_client::{self as rpc, InvitationEmailStatus};
use wiremock::matchers::{body_bytes, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use super::*;

const LIST_MINE: &str = "/codewire.v1.OrganizationService/ListMyInvitations";
const ACCEPT: &str = "/codewire.v1.OrganizationService/AcceptInvitation";
const LIST_MEMBERS: &str = "/codewire.v1.OrganizationService/ListMembers";
const REMOVE: &str = "/codewire.v1.OrganizationService/RemoveMember";
const LIST_INVITATIONS: &str = "/codewire.v1.OrganizationService/ListInvitations";
const CREATE_INVITATION: &str = "/codewire.v1.OrganizationService/CreateInvitation";
const REVOKE_INVITATION: &str = "/codewire.v1.OrganizationService/RevokeInvitation";

fn client(server: &MockServer) -> OrganizationClient {
    OrganizationClient::new(&config::ResolvedPlatformConfig::static_token(
        server.uri(),
        "synthetic-org-token",
        true,
        None,
    ))
    .unwrap()
}

fn proto(body: impl buffa::Message) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-type", "application/proto")
        .set_body_bytes(body.encode_to_vec())
}

fn refusal(code: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(400)
        .insert_header("content-type", "application/json")
        .set_body_json(serde_json::json!({ "code": code, "message": message }))
}

fn invitation(id: &str, slug: &str, name: &str) -> rpc::OrgInvitation {
    rpc::OrgInvitation {
        id: id.into(),
        org_id: format!("org_{slug}"),
        org_name: name.into(),
        org_slug: slug.into(),
        email: "invitee@example.test".into(),
        role: rpc::OrgRole::Admin.into(),
        status: rpc::InvitationStatus::Pending.into(),
        expires_at: Some(rpc::Timestamp {
            seconds: 1_795_000_000,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

async fn mine(server: &MockServer, invitations: Vec<rpc::OrgInvitation>) {
    Mock::given(method("POST"))
        .and(path(LIST_MINE))
        .respond_with(proto(rpc::ListMyInvitationsResponse {
            invitations,
            ..Default::default()
        }))
        .mount(server)
        .await;
}

fn accept_request(invitation_id: &str) -> Vec<u8> {
    buffa::Message::encode_to_vec(&rpc::AcceptInvitationRequest {
        invitation_id: invitation_id.into(),
        ..Default::default()
    })
}

/// `cw org accept` names the organization by slug, ID or name (ignoring
/// case) and accepts by invitation id alone: the request carries no token.
#[tokio::test]
async fn accepting_resolves_the_organization_and_sends_only_the_invitation_id() {
    let server = MockServer::start().await;
    mine(
        &server,
        vec![
            invitation("inv_acme", "acme", "Acme Labs"),
            invitation("inv_beta", "beta", "Beta"),
        ],
    )
    .await;
    Mock::given(method("POST"))
        .and(path(ACCEPT))
        .and(body_bytes(accept_request("inv_acme")))
        .respond_with(proto(rpc::AcceptInvitationResponse {
            org_id: "org_acme".into(),
            ..Default::default()
        }))
        .expect(3)
        .mount(&server)
        .await;

    for org in ["acme", "org_acme", "acme labs"] {
        assert_eq!(
            accept(&client(&server), org).await.unwrap(),
            "Joined Acme Labs (acme) as admin.",
            "{org}"
        );
    }
}

/// An unverified address is told plainly to verify it, then run the same
/// command again.
#[tokio::test]
async fn an_unverified_address_is_told_to_verify_and_retry() {
    let server = MockServer::start().await;
    mine(&server, vec![invitation("inv_acme", "acme", "Acme Labs")]).await;
    Mock::given(method("POST"))
        .and(path(ACCEPT))
        .respond_with(refusal(
            "failed_precondition",
            "verify your email address, then accept the invitation again",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let error = accept(&client(&server), "acme").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "your email address is not verified; verify it first (follow the link in Codewire's verification email), then run `cw org accept acme` again"
    );
}

/// With nothing pending, or nothing that matches, the command says so and
/// lists what is pending; it never calls AcceptInvitation.
#[tokio::test]
async fn nothing_pending_or_no_match_is_said_and_accepts_nothing() {
    let server = MockServer::start().await;
    mine(&server, Vec::new()).await;
    Mock::given(method("POST"))
        .and(path(ACCEPT))
        .respond_with(proto(rpc::AcceptInvitationResponse::default()))
        .expect(0)
        .mount(&server)
        .await;
    let none = accept(&client(&server), "acme").await.unwrap_err();
    assert!(
        none.to_string()
            .starts_with("no pending invitation to \"acme\": you have no pending invitations."),
        "{none}"
    );
    assert!(none.to_string().contains("verified email address"));

    let pending = [
        PendingInvitation {
            id: "inv_beta".into(),
            org_name: "Beta".into(),
            org_slug: "beta".into(),
            role: "member".into(),
            expires_at: "2026-11-19T10:00:00Z".into(),
            ..Default::default()
        },
        PendingInvitation {
            id: "inv_gamma".into(),
            org_name: "Beta".into(),
            org_slug: "beta-two".into(),
            role: "admin".into(),
            ..Default::default()
        },
    ];
    let unmatched = select_invitation(&pending, "acme").unwrap_err().to_string();
    assert!(
        unmatched.starts_with("no pending invitation to \"acme\". Your pending invitations:\n"),
        "{unmatched}"
    );
    assert!(unmatched.contains("beta-two"), "{unmatched}");
    let ambiguous = select_invitation(&pending, "beta ").unwrap();
    assert_eq!(ambiguous.id, "inv_beta", "an exact slug wins over names");
    let several = select_invitation(&pending, "BETA")
        .err()
        .unwrap()
        .to_string();
    assert_eq!(
        several,
        "the name \"BETA\" matches 2 pending invitations; name one by slug: beta, beta-two"
    );
}

fn member(user: &str, email: &str, role: rpc::OrgRole) -> rpc::OrgMember {
    rpc::OrgMember {
        id: format!("member_{user}"),
        org_id: "org_acme".into(),
        user_id: user.into(),
        email: email.into(),
        role: role.into(),
        assignments: vec!["viewer".into()],
        ..Default::default()
    }
}

async fn members(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path(LIST_MEMBERS))
        .respond_with(proto(rpc::ListMembersResponse {
            members: vec![
                member("user_owner", "owner@example.test", rpc::OrgRole::Owner),
                member("user_ada", "Ada@Example.test", rpc::OrgRole::Member),
            ],
            ..Default::default()
        }))
        .mount(server)
        .await;
}

fn remove_request(user: &str) -> Vec<u8> {
    buffa::Message::encode_to_vec(&rpc::RemoveMemberRequest {
        org_id: "org_acme".into(),
        user_id: user.into(),
        ..Default::default()
    })
}

/// `cw org member rm` names the member by user ID or by email ignoring case,
/// asks first, and removes nothing when declined.
#[tokio::test]
async fn removal_resolves_the_member_and_asks_first() {
    let server = MockServer::start().await;
    members(&server).await;
    Mock::given(method("POST"))
        .and(path(REMOVE))
        .and(body_bytes(remove_request("user_ada")))
        .respond_with(proto(rpc::RemoveMemberResponse::default()))
        .expect(2)
        .mount(&server)
        .await;
    let client = client(&server);

    let mut asked = Vec::new();
    let declined = remove_member(&client, "org_acme", "ada@example.test", |member| {
        asked.push((member.email.clone(), member.role.clone()));
        Ok(false)
    })
    .await
    .unwrap();
    assert_eq!(declined, None);
    assert_eq!(
        asked,
        [("Ada@Example.test".to_owned(), "member".to_owned())]
    );

    for user in ["ADA@example.test", "user_ada"] {
        let removed = remove_member(&client, "org_acme", user, |_| Ok(true))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(removed.user_id, "user_ada");
    }

    let unknown = remove_member(&client, "org_acme", "nobody@example.test", |_| {
        panic!("nobody to confirm")
    })
    .await
    .unwrap_err();
    assert_eq!(
        unknown.to_string(),
        "no member \"nobody@example.test\" in this organization; `cw org members` lists them"
    );
}

/// The server, not the CLI, refuses to remove an owner, and its reason is
/// what the user reads.
#[tokio::test]
async fn the_servers_refusal_to_remove_an_owner_is_shown() {
    let server = MockServer::start().await;
    members(&server).await;
    Mock::given(method("POST"))
        .and(path(REMOVE))
        .and(body_bytes(remove_request("user_owner")))
        .respond_with(refusal("invalid_argument", "cannot remove the owner"))
        .expect(1)
        .mount(&server)
        .await;

    let error = remove_member(&client(&server), "org_acme", "owner@example.test", |_| {
        Ok(true)
    })
    .await
    .unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        "remove member: cannot remove the owner"
    );
}

#[test]
fn members_and_invitations_read_as_tables_and_json() {
    let listed = [Member {
        user_id: "user_ada".into(),
        email: "ada@example.test".into(),
        name: Some("Ada".into()),
        role: "admin".into(),
        assignments: vec!["viewer".into()],
        joined_at: "2026-11-01T10:00:00Z".into(),
    }];
    assert_eq!(
        format_members_text(&listed),
        format!(
            "{:<32} {:<24} {:<8} USER ID\n{:<32} {:<24} {:<8} user_ada\n",
            "EMAIL", "NAME", "ROLE", "ada@example.test", "Ada", "admin"
        )
    );
    let json = serde_json::to_value(&listed).unwrap();
    assert_eq!(json[0]["user_id"], "user_ada");
    assert_eq!(json[0]["joined_at"], "2026-11-01T10:00:00Z");

    let pending = [PendingInvitation {
        id: "inv_acme".into(),
        org_id: "org_acme".into(),
        org_name: "Acme Labs".into(),
        org_slug: "acme".into(),
        role: "admin".into(),
        inviter_name: None,
        expires_at: "2026-11-19T10:00:00Z".into(),
    }];
    assert_eq!(
        format_pending_invitations_text(&pending),
        format!(
            "{:<24} {:<24} {:<8} EXPIRES\n{:<24} {:<24} {:<8} 2026-11-19T10:00:00Z\n",
            "ORGANIZATION", "SLUG", "ROLE", "Acme Labs", "acme", "admin"
        )
    );
    assert_eq!(
        format_pending_invitations_text(&[]),
        "No pending invitations. Invitations are listed only for a verified email address.\n"
    );
    let json = serde_json::to_value(&pending).unwrap();
    assert_eq!(json[0]["org_slug"], "acme");
    assert!(json[0].get("inviter_name").is_none());
}

/// Answers each request with the next response, then repeats the last.
struct Sequence(Mutex<VecDeque<ResponseTemplate>>);

impl Respond for Sequence {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        let mut responses = self.0.lock().unwrap();
        if responses.len() > 1 {
            responses.pop_front().unwrap()
        } else {
            responses.front().cloned().unwrap()
        }
    }
}

fn listed(status: InvitationEmailStatus, error: &str) -> ResponseTemplate {
    proto(rpc::ListInvitationsResponse {
        invitations: vec![
            invitation("inv_other", "acme", "Acme Labs"),
            rpc::OrgInvitation {
                email_status: status.into(),
                email_error: error.into(),
                ..invitation("inv_new", "acme", "Acme Labs")
            },
        ],
        ..Default::default()
    })
}

async fn observe(responses: Vec<ResponseTemplate>, window: Duration) -> InvitationEmail {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(LIST_INVITATIONS))
        .respond_with(Sequence(Mutex::new(responses.into())))
        .mount(&server)
        .await;
    client(&server)
        .invitation_email_with_policy("org_acme", "inv_new", Duration::from_millis(5), window)
        .await
}

/// The inviter's report follows the email's observed outcome: it waits while
/// the email is pending, stops at sent or failed, and after the bounded
/// wait says whether an attempt already failed.
#[tokio::test]
async fn the_invitation_email_outcome_is_observed() {
    let hang_guard = Duration::from_secs(30);
    assert_eq!(
        observe(
            vec![
                listed(InvitationEmailStatus::Pending, ""),
                listed(InvitationEmailStatus::Pending, ""),
                listed(InvitationEmailStatus::Sent, "")
            ],
            hang_guard
        )
        .await,
        InvitationEmail::Sent
    );
    assert_eq!(
        observe(
            vec![
                listed(InvitationEmailStatus::Pending, ""),
                listed(
                    InvitationEmailStatus::Failed,
                    "email delivery is not configured on this server"
                )
            ],
            hang_guard
        )
        .await,
        InvitationEmail::NotSent {
            reason: "email delivery is not configured on this server".into()
        }
    );
    assert_eq!(
        observe(
            vec![listed(
                InvitationEmailStatus::Skipped,
                "the invitation was revoked before its email was sent"
            )],
            hang_guard
        )
        .await,
        InvitationEmail::NotSent {
            reason: "the invitation was revoked before its email was sent".into()
        }
    );
    let short = Duration::from_millis(50);
    assert_eq!(
        observe(
            vec![listed(
                InvitationEmailStatus::Pending,
                "SES email request failed"
            )],
            short
        )
        .await,
        InvitationEmail::Retrying {
            reason: "SES email request failed".into()
        }
    );
    assert_eq!(
        observe(vec![listed(InvitationEmailStatus::Pending, "")], short).await,
        InvitationEmail::Queued
    );
    assert_eq!(
        observe(
            vec![listed(InvitationEmailStatus::Unspecified, "")],
            hang_guard
        )
        .await,
        InvitationEmail::NotOffered
    );
    assert_eq!(
        observe(
            vec![refusal(
                "permission_denied",
                "only owner or admin can view invitations"
            )],
            hang_guard
        )
        .await,
        InvitationEmail::Unknown {
            reason: "only owner or admin can view invitations".into()
        }
    );
}

/// A server that queues the email says so when the invitation is created,
/// and only then does the CLI wait for it; an older server is not asked.
/// The server's invitation limits and its verified-inviter rule (#4457) are
/// what the user reads, and a refused invitation has no link to print.
#[tokio::test]
async fn the_servers_invitation_limits_are_shown() {
    for (code, message) in [
        (
            "resource_exhausted",
            "invitation limit reached: one account can send at most 30 invitations an hour; \
             try again after Nov 13 14:05 UTC",
        ),
        (
            "failed_precondition",
            "verify your email address before inviting members",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(CREATE_INVITATION))
            .respond_with(refusal(code, message))
            .expect(1)
            .mount(&server)
            .await;
        let error = client(&server)
            .create_invitation(
                "org_acme",
                &CreateInvitationRequest {
                    email: "invitee@example.test".into(),
                    role: "member".into(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(format!("{error:#}"), message);
    }
}

#[tokio::test]
async fn the_cli_waits_only_when_the_server_queued_an_email() {
    for (status, queued) in [
        (InvitationEmailStatus::Pending, true),
        (InvitationEmailStatus::Unspecified, false),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(CREATE_INVITATION))
            .respond_with(proto(rpc::CreateInvitationResponse {
                invitation: Some(rpc::OrgInvitation {
                    email_status: status.into(),
                    ..invitation("inv_new", "acme", "Acme Labs")
                })
                .into(),
                token: "synthetic-invitation-capability".into(),
                ..Default::default()
            }))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(LIST_INVITATIONS))
            .respond_with(listed(InvitationEmailStatus::Sent, ""))
            .expect(u64::from(queued))
            .mount(&server)
            .await;
        let client = client(&server);
        let created = client
            .create_invitation(
                "org_acme",
                &CreateInvitationRequest {
                    email: "invitee@example.test".into(),
                    role: "admin".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(created.email_queued, queued);
        let report = report_invitation_email(&client, "org_acme", &created).await;
        let expected = if queued {
            "Invitation email sent to invitee@example.test. The link also works; the link is shown only once."
        } else {
            "Share the link; the link is shown only once."
        };
        assert_eq!(report, expected);
    }
}

#[test]
fn each_email_outcome_reads_as_one_plain_line() {
    let email = "invitee@example.test";
    for (outcome, expected) in [
        (
            InvitationEmail::NotSent {
                reason: "email delivery is not configured on this server".into(),
            },
            "Email not sent: email delivery is not configured on this server; share the link instead. The link is shown only once.",
        ),
        (
            InvitationEmail::Retrying {
                reason: "SES email request failed with HTTP 503 (Throttling)".into(),
            },
            "Email not sent yet: SES email request failed with HTTP 503 (Throttling); it will be retried. Share the link if it does not arrive; the link is shown only once.",
        ),
        (
            InvitationEmail::Queued,
            "The invitation email to invitee@example.test is not sent yet; share the link if it does not arrive. The link is shown only once.",
        ),
        (
            InvitationEmail::Unknown {
                reason: "session expired or invalid".into(),
            },
            "Could not check the invitation email (session expired or invalid); share the link if it does not arrive. The link is shown only once.",
        ),
    ] {
        assert_eq!(invitation_email_message(email, &outcome), expected);
    }
}

#[test]
fn the_membership_commands_parse() {
    let parse = |argv: &[&str]| match crate::Cli::try_parse_from(argv).unwrap().command {
        crate::Command::Org { command } => command.unwrap(),
        _ => panic!("not an org command"),
    };
    assert!(matches!(
        parse(&["cw", "org", "invitations", "--output", "json"]),
        OrgCommand::Invitations(OrgInvitationsArgs {
            output: OutputFormat::Json
        })
    ));
    assert!(matches!(
        parse(&["cw", "org", "accept", "acme"]),
        OrgCommand::Accept(OrgAcceptArgs { org }) if org == "acme"
    ));
    assert!(matches!(
        parse(&["cw", "org", "members", "--org", "acme"]),
        OrgCommand::Members(OrgMembersArgs { org: Some(org), output: OutputFormat::Text }) if org == "acme"
    ));
    for verb in ["rm", "remove"] {
        assert!(matches!(
            parse(&["cw", "org", "member", verb, "ada@example.test", "--yes"]),
            OrgCommand::Member {
                command: OrgMemberCommand::Rm(OrgMemberRmArgs { user, org: None, yes: true })
            } if user == "ada@example.test"
        ));
    }
    for verb in ["list", "ls"] {
        assert!(matches!(
            parse(&["cw", "org", "invitation", verb, "--org", "acme", "-o", "json"]),
            OrgCommand::Invitation {
                command: OrgInvitationCommand::List(OrgInvitationListArgs {
                    org: Some(org),
                    output: OutputFormat::Json,
                })
            } if org == "acme"
        ));
    }
    assert!(matches!(
        parse(&[
            "cw",
            "org",
            "invitation",
            "revoke",
            "ada@example.test",
            "--org",
            "acme",
            "--yes",
            "-o",
            "json",
        ]),
        OrgCommand::Invitation {
            command: OrgInvitationCommand::Revoke(OrgInvitationRevokeArgs {
                target,
                org: Some(org),
                yes: true,
                output: OutputFormat::Json,
            })
        } if target == "ada@example.test" && org == "acme"
    ));
    assert!(matches!(
        parse(&["cw", "org", "invitation", "revoke", "inv_123"]),
        OrgCommand::Invitation {
            command: OrgInvitationCommand::Revoke(OrgInvitationRevokeArgs {
                target,
                org: None,
                yes: false,
                output: OutputFormat::Text,
            })
        } if target == "inv_123"
    ));
    assert!(crate::Cli::try_parse_from(["cw", "org", "invitation", "revoke"]).is_err());
    assert!(crate::Cli::try_parse_from(["cw", "org", "accept"]).is_err());
}

const LIST_ORGS: &str = "/codewire.v1.OrganizationService/ListOrganizations";

async fn one_organization(server: &MockServer) {
    let organization = rpc::Organization {
        id: "org_acme".into(),
        name: "Acme".into(),
        slug: "acme".into(),
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path(LIST_ORGS))
        .respond_with(proto(rpc::ListOrganizationsResponse {
            organizations: vec![rpc::OrganizationMembership {
                organization: Some(organization).into(),
                role: rpc::OrgRole::ORG_ROLE_MEMBER.into(),
                ..Default::default()
            }],
            ..Default::default()
        }))
        .mount(server)
        .await;
}

/// `cw org leave` (#4519) names the organization by slug, asks first,
/// leaves nothing when declined, and removes only the caller's own
/// membership.
#[tokio::test]
async fn leaving_asks_first_and_removes_only_the_callers_membership() {
    let server = MockServer::start().await;
    one_organization(&server).await;
    Mock::given(method("POST"))
        .and(path(REMOVE))
        .and(body_bytes(remove_request("user_self")))
        .respond_with(proto(rpc::RemoveMemberResponse::default()))
        .expect(1)
        .mount(&server)
        .await;
    let client = client(&server);

    let mut asked = Vec::new();
    let declined = leave_organization(&client, "acme", "user_self", |org| {
        asked.push(org.name.clone());
        Ok(false)
    })
    .await
    .unwrap();
    assert!(declined.is_none());
    assert_eq!(asked, ["Acme"]);

    let left = leave_organization(&client, "acme", "user_self", |_| Ok(true))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((left.id.as_str(), left.slug.as_str()), ("org_acme", "acme"));

    let unknown = leave_organization(&client, "beta", "user_self", |_| Ok(true))
        .await
        .unwrap_err()
        .to_string();
    assert!(unknown.contains("\"beta\" not found"), "{unknown}");
}

/// The last owner's refusal reaches the user as the server says it.
#[tokio::test]
async fn the_last_owners_refusal_to_leave_is_shown() {
    let server = MockServer::start().await;
    one_organization(&server).await;
    Mock::given(method("POST"))
        .and(path(REMOVE))
        .respond_with(refusal(
            "failed_precondition",
            "you are the organization's only owner; make someone else an owner first, or delete the organization",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let error = leave_organization(&client(&server), "acme", "user_self", |_| Ok(true))
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}")
            .contains("make someone else an owner first, or delete the organization"),
        "{error:#}"
    );
}

fn org_invitation(
    id: &str,
    email: &str,
    role: rpc::OrgRole,
    status: rpc::InvitationStatus,
    inviter_name: Option<&str>,
) -> rpc::OrgInvitation {
    rpc::OrgInvitation {
        id: id.into(),
        org_id: "org_acme".into(),
        org_name: "Acme Labs".into(),
        org_slug: "acme".into(),
        email: email.into(),
        role: role.into(),
        inviter_name: inviter_name.map(str::to_owned),
        status: status.into(),
        expires_at: Some(rpc::Timestamp {
            seconds: 1_795_000_000,
            ..Default::default()
        })
        .into(),
        created_at: Some(rpc::Timestamp {
            seconds: 1_794_395_200,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

fn list_invitations_request(org_id: &str) -> Vec<u8> {
    buffa::Message::encode_to_vec(&rpc::ListInvitationsRequest {
        org_id: org_id.into(),
        ..Default::default()
    })
}

fn revoke_invitation_request(org_id: &str, invitation_id: &str) -> Vec<u8> {
    buffa::Message::encode_to_vec(&rpc::RevokeInvitationRequest {
        org_id: org_id.into(),
        invitation_id: invitation_id.into(),
        ..Default::default()
    })
}

/// `cw org invitation list` keeps only pending invitations and formats email,
/// role, inviter, expiry and ID as a plain table and as JSON.
#[tokio::test]
async fn listing_organization_invitations_keeps_only_pending_and_shows_fields() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(LIST_INVITATIONS))
        .and(body_bytes(list_invitations_request("org_acme")))
        .respond_with(proto(rpc::ListInvitationsResponse {
            invitations: vec![
                org_invitation(
                    "inv_ada",
                    "ada@example.test",
                    rpc::OrgRole::Admin,
                    rpc::InvitationStatus::Pending,
                    Some("Grace Hopper"),
                ),
                org_invitation(
                    "inv_lin",
                    "lin@example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Pending,
                    None,
                ),
                org_invitation(
                    "inv_accepted",
                    "joined@example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Accepted,
                    Some("Grace Hopper"),
                ),
                org_invitation(
                    "inv_revoked",
                    "revoked@example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Revoked,
                    Some("Grace Hopper"),
                ),
                org_invitation(
                    "inv_expired",
                    "expired@example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Expired,
                    Some("Grace Hopper"),
                ),
            ],
            ..Default::default()
        }))
        .expect(1)
        .mount(&server)
        .await;

    let listed = client(&server)
        .list_pending_invitations("org_acme")
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id, "inv_ada");
    assert_eq!(listed[1].id, "inv_lin");

    let text = format_org_invitations_text(&listed);
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(
        lines[0].contains("EMAIL")
            && lines[0].contains("ROLE")
            && lines[0].contains("INVITER")
            && lines[0].contains("EXPIRES")
            && lines[0].contains("ID"),
        "{text}"
    );
    assert!(
        lines[1].contains("ada@example.test")
            && lines[1].contains("admin")
            && lines[1].contains("Grace Hopper")
            && lines[1].contains("2026-11-18T11:06:40Z")
            && lines[1].contains("inv_ada"),
        "{text}"
    );
    assert!(
        lines[2].contains("lin@example.test")
            && lines[2].contains("member")
            && lines[2].contains(" - ")
            && lines[2].contains("inv_lin"),
        "{text}"
    );
    assert!(!text.contains('\x1b'), "piped text must contain no escapes");

    assert_eq!(
        format_org_invitations_text(&[]),
        "No pending invitations. Invite someone with `cw org invite EMAIL`.\n"
    );

    let json = serde_json::to_value(&listed).unwrap();
    assert_eq!(json[0]["id"], "inv_ada");
    assert_eq!(json[0]["email"], "ada@example.test");
    assert_eq!(json[0]["role"], "admin");
    assert_eq!(json[0]["inviter_name"], "Grace Hopper");
    assert_eq!(json[0]["expires_at"], "2026-11-18T11:06:40Z");
    assert_eq!(json[0]["status"], "pending");
    assert!(json[1].get("inviter_name").is_none());
}

/// `cw org invitation revoke` resolves by email (ignoring case) or by ID,
/// confirms first, revokes nothing when declined, and sends the resolved ID.
#[tokio::test]
async fn revoking_resolves_by_email_or_id_and_asks_first() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(LIST_INVITATIONS))
        .and(body_bytes(list_invitations_request("org_acme")))
        .respond_with(proto(rpc::ListInvitationsResponse {
            invitations: vec![
                org_invitation(
                    "inv_ada",
                    "Ada@Example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Pending,
                    Some("Grace"),
                ),
                org_invitation(
                    "inv_old",
                    "old@example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Revoked,
                    Some("Grace"),
                ),
            ],
            ..Default::default()
        }))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(REVOKE_INVITATION))
        .and(body_bytes(revoke_invitation_request("org_acme", "inv_ada")))
        .respond_with(proto(rpc::RevokeInvitationResponse::default()))
        .expect(2)
        .mount(&server)
        .await;
    let client = client(&server);

    let mut asked = Vec::new();
    let declined = revoke_org_invitation(&client, "org_acme", "ada@example.test", |invitation| {
        asked.push((invitation.email.clone(), invitation.role.clone()));
        Ok(false)
    })
    .await
    .unwrap();
    assert_eq!(declined, None);
    assert_eq!(
        asked,
        [("Ada@Example.test".to_owned(), "member".to_owned())]
    );

    for target in ["ADA@example.test", "inv_ada"] {
        let revoked = revoke_org_invitation(&client, "org_acme", target, |_| Ok(true))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(revoked.id, "inv_ada");
        assert_eq!(revoked.email, "Ada@Example.test");
    }
}

/// An unknown email or ID, or one that is no longer pending, says there was
/// nothing to revoke and never calls RevokeInvitation.
#[tokio::test]
async fn revoking_an_unknown_or_non_pending_target_says_nothing_to_revoke() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(LIST_INVITATIONS))
        .respond_with(proto(rpc::ListInvitationsResponse {
            invitations: vec![
                org_invitation(
                    "inv_ada",
                    "ada@example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Pending,
                    None,
                ),
                org_invitation(
                    "inv_revoked",
                    "revoked@example.test",
                    rpc::OrgRole::Member,
                    rpc::InvitationStatus::Revoked,
                    None,
                ),
            ],
            ..Default::default()
        }))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(REVOKE_INVITATION))
        .respond_with(proto(rpc::RevokeInvitationResponse::default()))
        .expect(0)
        .mount(&server)
        .await;
    let client = client(&server);

    for target in [
        "nobody@example.test",
        "inv_missing",
        "inv_revoked",
        "revoked@example.test",
    ] {
        let error = revoke_org_invitation(&client, "org_acme", target, |_| {
            panic!("nothing to confirm for {target}")
        })
        .await
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "nothing to revoke: no pending invitation for {target:?} in this organization; `cw org invitation list` lists them"
            ),
            "{target}"
        );
    }
}

/// A member who is not an owner or admin sees the server's refusal on both
/// listing and revoking.
#[tokio::test]
async fn a_member_is_refused_with_the_servers_message_for_listing_and_revoking() {
    let list_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(LIST_INVITATIONS))
        .respond_with(refusal(
            "permission_denied",
            "only owner or admin can view invitations",
        ))
        .expect(2)
        .mount(&list_server)
        .await;
    Mock::given(method("POST"))
        .and(path(REVOKE_INVITATION))
        .respond_with(proto(rpc::RevokeInvitationResponse::default()))
        .expect(0)
        .mount(&list_server)
        .await;

    let list_error = client(&list_server)
        .list_pending_invitations("org_acme")
        .await
        .unwrap_err();
    assert_eq!(
        format!("{list_error:#}"),
        "only owner or admin can view invitations"
    );

    let revoke_list_error = revoke_org_invitation(
        &client(&list_server),
        "org_acme",
        "ada@example.test",
        |_| panic!("should fail before confirmation"),
    )
    .await
    .unwrap_err();
    assert_eq!(
        format!("{revoke_list_error:#}"),
        "list invitations: only owner or admin can view invitations"
    );

    let revoke_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(LIST_INVITATIONS))
        .respond_with(proto(rpc::ListInvitationsResponse {
            invitations: vec![org_invitation(
                "inv_ada",
                "ada@example.test",
                rpc::OrgRole::Member,
                rpc::InvitationStatus::Pending,
                None,
            )],
            ..Default::default()
        }))
        .mount(&revoke_server)
        .await;
    Mock::given(method("POST"))
        .and(path(REVOKE_INVITATION))
        .respond_with(refusal(
            "permission_denied",
            "only owner or admin can revoke invitations",
        ))
        .expect(1)
        .mount(&revoke_server)
        .await;

    let revoke_error =
        revoke_org_invitation(&client(&revoke_server), "org_acme", "inv_ada", |_| Ok(true))
            .await
            .unwrap_err();
    assert_eq!(
        format!("{revoke_error:#}"),
        "revoke invitation: only owner or admin can revoke invitations"
    );
}

#[test]
fn revoking_confirmation_requires_yes_without_a_terminal_or_in_json_mode() {
    let invitation = OrgInvitation {
        id: "inv_ada".into(),
        email: "ada@example.test".into(),
        role: "member".into(),
        ..Default::default()
    };

    assert!(
        confirm_invitation_revoke(&invitation, "Acme Labs", true, true, false, |_| {
            panic!("--yes must not ask")
        })
        .unwrap()
    );

    let json_error = confirm_invitation_revoke(&invitation, "Acme Labs", false, true, true, |_| {
        panic!("--output json must not ask")
    })
    .unwrap_err()
    .to_string();
    assert!(
        json_error.contains("--output json") && json_error.contains("--yes"),
        "{json_error}"
    );

    let non_tty_error =
        confirm_invitation_revoke(&invitation, "Acme Labs", false, false, false, |_| {
            panic!("non-terminal must not ask")
        })
        .unwrap_err()
        .to_string();
    assert!(
        non_tty_error.contains("no terminal") && non_tty_error.contains("--yes"),
        "{non_tty_error}"
    );

    let mut prompt = String::new();
    let confirmed =
        confirm_invitation_revoke(&invitation, "Acme Labs", false, false, true, |question| {
            prompt = question.to_owned();
            Ok(true)
        })
        .unwrap();
    assert!(confirmed);
    assert_eq!(
        prompt,
        "Revoke pending invitation for ada@example.test (member) in Acme Labs?"
    );
}
