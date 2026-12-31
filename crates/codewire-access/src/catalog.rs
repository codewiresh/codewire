use std::collections::{BTreeMap, BTreeSet};

use crate::{
    BrokerOperationId, BrokerRouteId, CapabilityPolicy, CapabilitySlot, CredentialAuthKind,
    GrantPermission, ProviderCatalog, ProviderDefinition, ProviderId,
};

/// Operation of the dedicated Codex login permission. It names a listed direct
/// delivery exception (docs/dev/SECRETS-AND-CREDENTIALS.md): the Sandbox
/// creator's own personal Codex ChatGPT access and ID tokens, sealed to the
/// workspace daemon. No HTTP route or other operation implies it.
pub const CODEX_LOGIN_OPERATION: &str = "codex-login";
/// Route of the dedicated Codex login permission. It is not an HTTP route.
pub const CODEX_LOGIN_ROUTE: &str = "codex-login";

/// The Codex slot's dedicated permission for sealed login delivery. Holding it
/// is necessary, never sufficient: the broker also requires a hosted Sandbox,
/// an Active OAuth credential, and the creator as credential owner, profile
/// owner and confirming user.
pub fn codex_login_permission() -> GrantPermission {
    GrantPermission {
        operation: BrokerOperationId::parse(CODEX_LOGIN_OPERATION)
            .expect("built-in Codex login operation ID"),
        route: BrokerRouteId::parse(CODEX_LOGIN_ROUTE).expect("built-in Codex login route ID"),
    }
}

/// Operation of the dedicated Claude login permission, the other listed direct
/// delivery exception: the Sandbox creator's own personal Claude sign-in
/// access token, sealed to the workspace daemon. No HTTP route or other
/// operation implies it.
pub const CLAUDE_LOGIN_OPERATION: &str = "claude-login";
/// Route of the dedicated Claude login permission. It is not an HTTP route.
pub const CLAUDE_LOGIN_ROUTE: &str = "claude-login";

/// The Anthropic slot's dedicated permission for sealed login delivery.
/// Holding it is necessary, never sufficient: the broker also requires a
/// hosted Sandbox, an Active Claude sign-in (never an API key or a Claude
/// subscription token), and the creator as credential owner, profile owner and
/// confirming user.
pub fn claude_login_permission() -> GrantPermission {
    GrantPermission {
        operation: BrokerOperationId::parse(CLAUDE_LOGIN_OPERATION)
            .expect("built-in Claude login operation ID"),
        route: BrokerRouteId::parse(CLAUDE_LOGIN_ROUTE).expect("built-in Claude login route ID"),
    }
}

/// Operation of the dedicated Antigravity login delivery permission (#6555).
/// Delivers only the environment's `cwp1_` placeholder, the public managed
/// refresh marker, and non-secret `id_token_email`, and only when front-door
/// interception is active — never a real Google access, refresh, or ID token.
pub const ANTIGRAVITY_LOGIN_OPERATION: &str = "antigravity-login";
/// Route of the dedicated Antigravity login delivery permission. Not an HTTP route.
pub const ANTIGRAVITY_LOGIN_ROUTE: &str = "antigravity-login";

/// The Antigravity slot's dedicated permission for placeholder login delivery.
pub fn antigravity_login_permission() -> GrantPermission {
    GrantPermission {
        operation: BrokerOperationId::parse(ANTIGRAVITY_LOGIN_OPERATION)
            .expect("built-in Antigravity login operation ID"),
        route: BrokerRouteId::parse(ANTIGRAVITY_LOGIN_ROUTE)
            .expect("built-in Antigravity login route ID"),
    }
}

/// Return the provider credential forms and capabilities admitted by the
/// current Codewire credential stack.
///
/// The catalog is deliberately narrower than the type system. Storable
/// provider credentials and runnable capability adapters are both explicit:
/// enrollment may land before execution without making a half-working grant
/// selectable. An absent combination is unsupported rather than inferred from
/// ambient host configuration.
pub fn builtin_provider_catalog() -> ProviderCatalog {
    ProviderCatalog::from_definitions([
        ProviderDefinition {
            id: ProviderId::parse("ssh").expect("built-in SSH provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::SshKey]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::parse("ssh").expect("canonical SSH capability slot"),
                policy(
                    &[CredentialAuthKind::SshKey],
                    &[("ssh-identities", "ssh-agent"), ("ssh-sign", "ssh-agent")],
                ),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("openai").expect("built-in OpenAI provider ID"),
            authentication_kinds: BTreeSet::from([
                CredentialAuthKind::OAuth,
                CredentialAuthKind::ApiKey,
            ]),
            capabilities: BTreeMap::from([
                (
                    CapabilitySlot::codex(),
                    CapabilityPolicy {
                        authentication_kinds: BTreeSet::from([
                            CredentialAuthKind::OAuth,
                            CredentialAuthKind::ApiKey,
                        ]),
                        permissions: BTreeSet::from([
                            GrantPermission {
                                operation: BrokerOperationId::parse("responses")
                                    .expect("built-in Responses operation ID"),
                                route: BrokerRouteId::parse("openai-api")
                                    .expect("built-in OpenAI route ID"),
                            },
                            codex_login_permission(),
                        ]),
                    },
                ),
                (
                    CapabilitySlot::openai(),
                    policy(
                        &[CredentialAuthKind::ApiKey],
                        &[("responses", "openai-api")],
                    ),
                ),
            ]),
        },
        // One Anthropic slot holds an API key, a Claude subscription token
        // (`claude setup-token`, its OAuth form) or a Claude sign-in (Claude
        // Code's own claude.ai login, which the broker refreshes). All reach
        // the whole Anthropic API through the broker's transparent route,
        // whose one operation covers every request.
        ProviderDefinition {
            id: ProviderId::parse("anthropic").expect("built-in Anthropic provider ID"),
            authentication_kinds: BTreeSet::from([
                CredentialAuthKind::OAuth,
                CredentialAuthKind::ApiKey,
                CredentialAuthKind::ClaudeSignIn,
                CredentialAuthKind::AwsAccessKey,
                CredentialAuthKind::AwsWebIdentity,
            ]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::anthropic(),
                CapabilityPolicy {
                    authentication_kinds: BTreeSet::from([
                        CredentialAuthKind::OAuth,
                        CredentialAuthKind::ApiKey,
                        CredentialAuthKind::ClaudeSignIn,
                        CredentialAuthKind::AwsAccessKey,
                        CredentialAuthKind::AwsWebIdentity,
                    ]),
                    permissions: BTreeSet::from([
                        GrantPermission {
                            operation: BrokerOperationId::parse("messages")
                                .expect("built-in Messages operation ID"),
                            route: BrokerRouteId::parse("anthropic-api")
                                .expect("built-in Anthropic route ID"),
                        },
                        GrantPermission {
                            operation: BrokerOperationId::parse("invoke")
                                .expect("built-in Bedrock invoke operation ID"),
                            route: BrokerRouteId::parse("bedrock-api")
                                .expect("built-in Bedrock route ID"),
                        },
                        claude_login_permission(),
                    ]),
                },
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("github").expect("built-in GitHub provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::OAuth]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::github(),
                policy(
                    &[CredentialAuthKind::OAuth],
                    &[
                        ("git-fetch", "github-https"),
                        ("git-push", "github-https"),
                        ("rest", "github-api"),
                        ("graphql", "github-api"),
                    ],
                ),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("google").expect("built-in Google provider ID"),
            authentication_kinds: BTreeSet::from([
                CredentialAuthKind::ApiKey,
                CredentialAuthKind::OAuth,
            ]),
            capabilities: BTreeMap::from([
                (
                    CapabilitySlot::gemini(),
                    policy(&[CredentialAuthKind::ApiKey], &[("generate", "gemini-api")]),
                ),
                (
                    CapabilitySlot::antigravity(),
                    CapabilityPolicy {
                        authentication_kinds: BTreeSet::from([CredentialAuthKind::OAuth]),
                        permissions: BTreeSet::from([
                            GrantPermission {
                                operation: BrokerOperationId::parse("generate")
                                    .expect("built-in generate operation ID"),
                                route: BrokerRouteId::parse("antigravity-api")
                                    .expect("built-in Antigravity route ID"),
                            },
                            antigravity_login_permission(),
                        ]),
                    },
                ),
            ]),
        },
        ProviderDefinition {
            id: ProviderId::parse("amp").expect("built-in Amp provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::ApiKey]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::amp(),
                policy(&[CredentialAuthKind::ApiKey], &[("api", "amp-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("kimi").expect("built-in Kimi provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::ApiKey]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::kimi(),
                policy(&[CredentialAuthKind::ApiKey], &[("api", "kimi-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("zai").expect("built-in Z.ai provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::ApiKey]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::zai(),
                policy(&[CredentialAuthKind::ApiKey], &[("api", "zai-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("gmail").expect("built-in Gmail provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::OAuth]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::gmail(),
                policy(&[CredentialAuthKind::OAuth], &[("api", "gmail-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("slack").expect("built-in Slack provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::OAuth]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::slack(),
                policy(&[CredentialAuthKind::OAuth], &[("api", "slack-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("linq").expect("built-in Linq provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::ApiKey]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::messaging(),
                policy(&[CredentialAuthKind::ApiKey], &[("messages", "linq-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("blooio").expect("built-in Blooio provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::ApiKey]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::messaging(),
                policy(&[CredentialAuthKind::ApiKey], &[("messages", "blooio-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("sendblue").expect("built-in Sendblue provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::ApiKey]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::messaging(),
                policy(
                    &[CredentialAuthKind::ApiKey],
                    &[("messages", "sendblue-api")],
                ),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("notion").expect("built-in Notion provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::OAuth]),
            capabilities: BTreeMap::from([(
                CapabilitySlot::notion(),
                policy(&[CredentialAuthKind::OAuth], &[("api", "notion-api")]),
            )]),
        },
        ProviderDefinition {
            id: ProviderId::parse("registry").expect("built-in registry provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::AccessToken]),
            capabilities: BTreeMap::new(),
        },
        ProviderDefinition {
            id: ProviderId::parse("bound").expect("built-in bound provider ID"),
            authentication_kinds: BTreeSet::from([CredentialAuthKind::AccessToken]),
            capabilities: BTreeMap::new(),
        },
    ])
    .expect("built-in provider catalog")
}

fn policy(kinds: &[CredentialAuthKind], permissions: &[(&str, &str)]) -> CapabilityPolicy {
    CapabilityPolicy {
        authentication_kinds: kinds.iter().copied().collect(),
        permissions: permissions
            .iter()
            .map(|(operation, route)| GrantPermission {
                operation: BrokerOperationId::parse(*operation).expect("built-in operation"),
                route: BrokerRouteId::parse(*route).expect("built-in route"),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_destination_families_require_exact_named_slot_provider_and_form() {
        use crate::{
            CredentialId, CredentialMetadata, CredentialStatus, HttpProvider, Owner, OwnerId,
            Placement,
        };
        let mut credential = CredentialMetadata {
            id: CredentialId::parse("synthetic-credential").unwrap(),
            placement: Placement::Local,
            owner: Owner::User(OwnerId::parse("synthetic-owner").unwrap()),
            provider: ProviderId::parse("openai").unwrap(),
            authentication_kind: CredentialAuthKind::ApiKey,
            display_name: "synthetic-only".into(),
            account_hint: None,
            ssh_public_key: None,
            registry_binding: None,
            bound_binding: None,
            status: CredentialStatus::Active,
            expires_at_unix: None,
            revocation_generation: 1,
        };
        for (slot, provider, kind, expected) in [
            (
                "codex",
                "openai",
                CredentialAuthKind::ApiKey,
                Some(HttpProvider::OpenAiApiKey),
            ),
            (
                "openai",
                "openai",
                CredentialAuthKind::ApiKey,
                Some(HttpProvider::OpenAiApiKey),
            ),
            (
                "codex",
                "openai",
                CredentialAuthKind::OAuth,
                Some(HttpProvider::CodexOAuth),
            ),
            ("openai", "openai", CredentialAuthKind::OAuth, None),
            (
                "anthropic",
                "anthropic",
                CredentialAuthKind::ApiKey,
                Some(HttpProvider::AnthropicApiKey),
            ),
            (
                "anthropic",
                "anthropic",
                CredentialAuthKind::OAuth,
                Some(HttpProvider::AnthropicSubscriptionToken),
            ),
            (
                "anthropic",
                "anthropic",
                CredentialAuthKind::ClaudeSignIn,
                Some(HttpProvider::AnthropicClaudeSignIn),
            ),
            ("codex", "anthropic", CredentialAuthKind::OAuth, None),
            ("codex", "anthropic", CredentialAuthKind::ClaudeSignIn, None),
            (
                "anthropic",
                "openai",
                CredentialAuthKind::ClaudeSignIn,
                None,
            ),
            ("anthropic", "openai", CredentialAuthKind::OAuth, None),
            (
                "github",
                "github",
                CredentialAuthKind::OAuth,
                Some(HttpProvider::GitHubOAuth),
            ),
            ("github", "github", CredentialAuthKind::ApiKey, None),
            (
                "amp",
                "amp",
                CredentialAuthKind::ApiKey,
                Some(HttpProvider::AmpApiKey),
            ),
            ("amp", "amp", CredentialAuthKind::OAuth, None),
            (
                "kimi",
                "kimi",
                CredentialAuthKind::ApiKey,
                Some(HttpProvider::KimiApiKey),
            ),
            ("kimi", "kimi", CredentialAuthKind::OAuth, None),
            (
                "zai",
                "zai",
                CredentialAuthKind::ApiKey,
                Some(HttpProvider::ZaiApiKey),
            ),
            ("zai", "zai", CredentialAuthKind::OAuth, None),
            ("codex", "github", CredentialAuthKind::OAuth, None),
            ("other", "openai", CredentialAuthKind::ApiKey, None),
        ] {
            credential.provider = ProviderId::parse(provider).unwrap();
            credential.authentication_kind = kind;
            assert_eq!(
                HttpProvider::for_credential(&CapabilitySlot::parse(slot).unwrap(), &credential),
                expected
            );
        }
        assert!(serde_json::from_str::<HttpProvider>("\"unknown\"").is_err());
        assert!(HttpProvider::parse("github-app-authorization").is_none());
        assert!(HttpProvider::parse("codex-device-enrollment").is_none());
        assert!(HttpProvider::parse("claude-sign-in-enrollment").is_none());
        assert!(HttpProvider::parse("codex-token-revocation").is_none());
        assert!(HttpProvider::parse("github-app-token-revocation").is_none());
        assert!(
            HttpProvider::ClaudeSignInEnrollment
                .reserved_environment_keys()
                .is_empty()
        );
        for provider in [
            HttpProvider::AnthropicApiKey,
            HttpProvider::AnthropicSubscriptionToken,
            HttpProvider::AnthropicClaudeSignIn,
        ] {
            assert_eq!(HttpProvider::parse(provider.as_str()), Some(provider));
            // Every Anthropic form owns the same stock-client names.
            assert_eq!(
                provider.reserved_environment_keys(),
                [
                    "ANTHROPIC_BASE_URL",
                    "ANTHROPIC_API_KEY",
                    "ANTHROPIC_AUTH_TOKEN",
                    "CLAUDE_CODE_OAUTH_TOKEN",
                ]
            );
        }
        assert_eq!(
            HttpProvider::AnthropicSubscriptionToken.as_str(),
            "anthropic-subscription-token"
        );
    }

    #[test]
    fn builtins_admit_only_typed_provider_capabilities() {
        let catalog = builtin_provider_catalog();
        let ssh = catalog.get(&ProviderId::parse("ssh").unwrap()).unwrap();
        assert_eq!(
            ssh.authentication_kinds,
            BTreeSet::from([CredentialAuthKind::SshKey])
        );
        assert_eq!(
            ssh.capabilities,
            BTreeMap::from([(
                CapabilitySlot::parse("ssh").unwrap(),
                policy(
                    &[CredentialAuthKind::SshKey],
                    &[("ssh-identities", "ssh-agent"), ("ssh-sign", "ssh-agent")]
                ),
            )])
        );
        let provider = catalog
            .get(&ProviderId::parse("openai").unwrap())
            .expect("OpenAI provider");
        let codex = provider
            .capabilities
            .get(&CapabilitySlot::codex())
            .expect("Codex capability");

        assert_eq!(
            codex.authentication_kinds,
            BTreeSet::from([CredentialAuthKind::OAuth, CredentialAuthKind::ApiKey,])
        );
        assert_eq!(provider.authentication_kinds, codex.authentication_kinds);
        assert_eq!(
            codex.permissions,
            BTreeSet::from([
                GrantPermission {
                    operation: BrokerOperationId::parse("responses").unwrap(),
                    route: BrokerRouteId::parse("openai-api").unwrap(),
                },
                GrantPermission {
                    operation: BrokerOperationId::parse("codex-login").unwrap(),
                    route: BrokerRouteId::parse("codex-login").unwrap(),
                },
            ])
        );
        // Each dedicated login permission belongs to its own slot alone.
        for (id, provider) in [
            ("openai", provider),
            (
                "github",
                catalog.get(&ProviderId::parse("github").unwrap()).unwrap(),
            ),
            (
                "anthropic",
                catalog
                    .get(&ProviderId::parse("anthropic").unwrap())
                    .unwrap(),
            ),
            ("ssh", ssh),
        ] {
            for (slot, policy) in &provider.capabilities {
                assert_eq!(
                    policy.permissions.contains(&codex_login_permission()),
                    id == "openai" && *slot == CapabilitySlot::codex(),
                    "{id}/{slot}"
                );
                assert_eq!(
                    policy.permissions.contains(&claude_login_permission()),
                    id == "anthropic" && *slot == CapabilitySlot::anthropic(),
                    "{id}/{slot}"
                );
            }
        }

        let github = catalog
            .get(&ProviderId::parse("github").unwrap())
            .expect("GitHub provider");
        assert_eq!(
            github.authentication_kinds,
            BTreeSet::from([CredentialAuthKind::OAuth])
        );
        assert_eq!(
            github.capabilities[&CapabilitySlot::github()],
            policy(
                &[CredentialAuthKind::OAuth],
                &[
                    ("git-fetch", "github-https"),
                    ("git-push", "github-https"),
                    ("rest", "github-api"),
                    ("graphql", "github-api"),
                ]
            )
        );
        assert_eq!(
            provider.capabilities[&CapabilitySlot::openai()],
            policy(
                &[CredentialAuthKind::ApiKey],
                &[("responses", "openai-api")]
            )
        );
        let anthropic = catalog
            .get(&ProviderId::parse("anthropic").unwrap())
            .unwrap();
        assert_eq!(
            anthropic.authentication_kinds,
            BTreeSet::from([
                CredentialAuthKind::OAuth,
                CredentialAuthKind::ApiKey,
                CredentialAuthKind::ClaudeSignIn,
                CredentialAuthKind::AwsAccessKey,
                CredentialAuthKind::AwsWebIdentity,
            ])
        );
        assert_eq!(
            anthropic.capabilities[&CapabilitySlot::anthropic()],
            policy(
                &[
                    CredentialAuthKind::OAuth,
                    CredentialAuthKind::ApiKey,
                    CredentialAuthKind::ClaudeSignIn,
                    CredentialAuthKind::AwsAccessKey,
                    CredentialAuthKind::AwsWebIdentity,
                ],
                &[
                    ("messages", "anthropic-api"),
                    ("invoke", "bedrock-api"),
                    ("claude-login", "claude-login")
                ]
            )
        );
        // The Claude sign-in is an Anthropic form only.
        for id in ["openai", "anthropic", "github", "ssh"] {
            let provider = catalog.get(&ProviderId::parse(id).unwrap()).unwrap();
            assert_eq!(
                provider.supports_authentication_kind(CredentialAuthKind::ClaudeSignIn),
                id == "anthropic",
                "{id}"
            );
        }
    }
}
