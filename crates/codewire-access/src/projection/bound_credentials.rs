//! Guest projection for host-bound generic `header` and `basic` credentials
//! (#5043; docs/dev/SECRETS-AND-CREDENTIALS.md, "Placeholder derivation,
//! hosts, and guest projection").
//!
//! - `header` credentials project their `cwp1_` placeholder into their
//!   validated environment variable, failing closed on any name collision with
//!   an already-projected variable.
//! - `basic` credentials project per-host Git credential helpers and
//!   `http.https://<host>/.sslCAInfo` via `GIT_CONFIG_COUNT` /
//!   `GIT_CONFIG_KEY_<i>` / `GIT_CONFIG_VALUE_<i>`, preserving any existing
//!   Git config entries (such as GitHub's) and adding zero `insteadOf`
//!   rewrites for non-GitHub hosts.

use std::collections::BTreeSet;

use crate::{
    BoundCredentialEnvVar, BoundCredentialPlaceholder, BoundHost,
    ManagedCredentialClientProjection, Presentation, ProjectionError,
};

/// One `header` host-bound credential projected as an environment variable.
#[derive(Clone, Debug)]
pub struct BoundCredentialEnvEntry {
    pub env_var: BoundCredentialEnvVar,
    pub placeholder: BoundCredentialPlaceholder,
}

/// One `basic` host-bound credential projected as a per-host HTTPS Git
/// credential helper (with no `insteadOf` rewrite).
#[derive(Clone, Debug)]
pub struct BoundCredentialGitEntry {
    pub host: BoundHost,
    pub username: String,
    pub placeholder: BoundCredentialPlaceholder,
}

impl BoundCredentialGitEntry {
    /// Validate `username` with the exact `Presentation::basic` grammar so it
    /// contains no single quotes or shell control characters when embedded in
    /// the generated Git credential helper snippet.
    pub fn new(
        host: BoundHost,
        username: &str,
        placeholder: BoundCredentialPlaceholder,
    ) -> Result<Self, ProjectionError> {
        let Presentation::Basic { username } = Presentation::basic(Some(username))
            .map_err(|_| ProjectionError::InvalidManagedClientSelection)?
        else {
            return Err(ProjectionError::InvalidManagedClientSelection);
        };
        Ok(Self {
            host,
            username,
            placeholder,
        })
    }
}

impl ManagedCredentialClientProjection {
    /// Project selected host-bound `header` environment variables and `basic`
    /// per-host HTTPS Git credential helpers into this intercepted projection.
    ///
    /// Fails closed on any variable name collision or duplicate Git host, and
    /// never adds `url.*.insteadOf` rewrites for non-GitHub hosts.
    pub fn with_intercepted_bound_credentials(
        mut self,
        env_entries: &[BoundCredentialEnvEntry],
        git_entries: &[BoundCredentialGitEntry],
        trust_bundle: &str,
    ) -> Result<Self, ProjectionError> {
        let mut seen_vars = BTreeSet::new();
        for entry in env_entries {
            let name = entry.env_var.as_str();
            if !seen_vars.insert(name) || self.environment.contains_key(name) {
                return Err(ProjectionError::ManagedEnvironmentCollision);
            }
        }

        let mut seen_hosts = BTreeSet::new();
        for entry in git_entries {
            if !seen_hosts.insert(entry.host.as_str()) {
                return Err(ProjectionError::ManagedEnvironmentCollision);
            }
            // Validate username grammar again as defense-in-depth before
            // interpolating into the Git credential helper snippet.
            if Presentation::basic(Some(&entry.username)).is_err() {
                return Err(ProjectionError::InvalidManagedClientSelection);
            }
        }

        if !git_entries.is_empty() && trust_bundle.trim().is_empty() {
            return Err(ProjectionError::InvalidManagedClientSelection);
        }

        for entry in env_entries {
            self.environment.insert(
                entry.env_var.as_str().to_owned(),
                entry.placeholder.as_str().to_owned(),
            );
        }

        if !git_entries.is_empty() {
            let mut next_index = match self.environment.get("GIT_CONFIG_COUNT") {
                Some(raw) => raw
                    .parse::<usize>()
                    .map_err(|_| ProjectionError::ManagedEnvironmentCollision)?,
                None => 0,
            };
            let mut push_git_config = |key: String, value: String| {
                self.environment
                    .insert(format!("GIT_CONFIG_KEY_{next_index}"), key);
                self.environment
                    .insert(format!("GIT_CONFIG_VALUE_{next_index}"), value);
                next_index += 1;
            };
            for entry in git_entries {
                let host = entry.host.as_str();
                push_git_config(
                    format!("http.https://{host}/.sslCAInfo"),
                    trust_bundle.to_owned(),
                );
                let helper_key = format!("credential.https://{host}.helper");
                // Clear any helper configured earlier for this exact host.
                push_git_config(helper_key.clone(), String::new());
                push_git_config(
                    helper_key,
                    bound_git_credential_helper(&entry.username, &entry.placeholder),
                );
            }
            self.environment
                .insert("GIT_CONFIG_COUNT".into(), next_index.to_string());
        }

        Ok(self)
    }
}

/// Shell snippet Git executes as a per-host credential helper for `https://<host>`:
/// answers `get` with the non-secret username and placeholder, and ignores
/// `store`/`erase`. Both `username` (`[A-Za-z0-9._~-]`) and `placeholder`
/// (`[A-Za-z0-9_-]`) disallow `'`, so single-quoting prevents POSIX tilde
/// expansion (e.g. `~` or `~root`) and `--` terminates `printf` options.
fn bound_git_credential_helper(username: &str, placeholder: &BoundCredentialPlaceholder) -> String {
    format!(
        "!f() {{ test \"$1\" = get && printf -- 'username=%s\\npassword=%s\\n' '{username}' '{}'; }}; f",
        placeholder.as_str()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CapabilitySlot, CredentialId, CredentialPlaceholder, EnvironmentId, Interception,
        ManagedCredentialClientPlacement, ManagedCredentialClients, PLACEHOLDER_KEY_BYTES,
        PlaceholderKey, PlaceholderPrefix, ReservedHosts,
    };

    fn key() -> PlaceholderKey {
        PlaceholderKey::from_slice(&[0x11; PLACEHOLDER_KEY_BYTES]).unwrap()
    }

    #[test]
    fn projects_header_env_var_and_basic_git_helper_beside_github_without_insteadof() {
        let k = key();
        let env = EnvironmentId::parse("env-forge").unwrap();
        let c_api = CredentialId::parse("cred-forge-api").unwrap();
        let c_git = CredentialId::parse("cred-forge-git").unwrap();
        let p_api = BoundCredentialPlaceholder::derive(
            &k,
            &env,
            &c_api,
            Some(&PlaceholderPrefix::parse("fj_").unwrap()),
        );
        let p_git = BoundCredentialPlaceholder::derive(&k, &env, &c_git, None);
        let gh_placeholder =
            CredentialPlaceholder::derive(&k, &env, &CapabilitySlot::parse("github").unwrap());

        let clients = ManagedCredentialClients::from_profile_slots(["github"]).unwrap();
        let interception =
            Interception::new(None).with_github(gh_placeholder, "/run/ca-bundle.pem");
        let base = clients.for_placement_intercepted(
            ManagedCredentialClientPlacement::Platform,
            Some(&interception),
        );
        let before_count: usize = base.environment["GIT_CONFIG_COUNT"].parse().unwrap();

        let projected = base
            .with_intercepted_bound_credentials(
                &[BoundCredentialEnvEntry {
                    env_var: BoundCredentialEnvVar::parse("FORGE_API_TOKEN").unwrap(),
                    placeholder: p_api.clone(),
                }],
                &[BoundCredentialGitEntry::new(
                    BoundHost::parse("forge.example.com", &ReservedHosts::default()).unwrap(),
                    "forge-bot",
                    p_git.clone(),
                )
                .unwrap()],
                "/run/ca-bundle.pem",
            )
            .expect("projection succeeds");

        let env_map = &projected.environment;
        assert_eq!(
            env_map.get("FORGE_API_TOKEN").map(String::as_str),
            Some(p_api.as_str())
        );

        let after_count: usize = env_map["GIT_CONFIG_COUNT"].parse().unwrap();
        assert_eq!(after_count, before_count + 3);

        // GitHub entries stay intact and forge gets sslCAInfo + helper clear + helper, zero insteadOf
        let keys_values: Vec<(&str, &str)> = (0..after_count)
            .map(|i| {
                (
                    env_map[&format!("GIT_CONFIG_KEY_{i}")].as_str(),
                    env_map[&format!("GIT_CONFIG_VALUE_{i}")].as_str(),
                )
            })
            .collect();
        assert!(keys_values.contains(&(
            "http.https://forge.example.com/.sslCAInfo",
            "/run/ca-bundle.pem"
        )));
        assert!(keys_values.contains(&("credential.https://forge.example.com.helper", "")));
        assert!(keys_values.iter().any(|(k, v)| {
            *k == "credential.https://forge.example.com.helper"
                && v.contains("forge-bot")
                && v.contains(p_git.as_str())
        }));
        assert!(
            !keys_values
                .iter()
                .any(|(k, _)| k.contains("forge.example.com") && k.contains("insteadOf")),
            "non-GitHub host must never receive an insteadOf rewrite"
        );
    }

    #[test]
    fn refuses_colliding_env_var_and_duplicate_git_hosts() {
        let k = key();
        let env = EnvironmentId::parse("env-collide").unwrap();
        let p = BoundCredentialPlaceholder::derive(
            &k,
            &env,
            &CredentialId::parse("cred-1").unwrap(),
            None,
        );
        let base = ManagedCredentialClients::default()
            .for_placement(ManagedCredentialClientPlacement::Platform);

        // Duplicate env var in input fails closed
        let dup_env = base.clone().with_intercepted_bound_credentials(
            &[
                BoundCredentialEnvEntry {
                    env_var: BoundCredentialEnvVar::parse("VENDOR_TOKEN").unwrap(),
                    placeholder: p.clone(),
                },
                BoundCredentialEnvEntry {
                    env_var: BoundCredentialEnvVar::parse("VENDOR_TOKEN").unwrap(),
                    placeholder: p.clone(),
                },
            ],
            &[],
            "/run/ca.pem",
        );
        assert_eq!(dup_env, Err(ProjectionError::ManagedEnvironmentCollision));

        // Duplicate Git host in input fails closed
        let host = BoundHost::parse("forge.example.com", &ReservedHosts::default()).unwrap();
        let dup_git = base.with_intercepted_bound_credentials(
            &[],
            &[
                BoundCredentialGitEntry::new(host.clone(), "u1", p.clone()).unwrap(),
                BoundCredentialGitEntry::new(host, "u2", p).unwrap(),
            ],
            "/run/ca.pem",
        );
        assert_eq!(dup_git, Err(ProjectionError::ManagedEnvironmentCollision));
    }

    #[test]
    fn git_helper_single_quotes_tilde_and_dash_usernames_without_expansion() {
        let k = key();
        let env = EnvironmentId::parse("env-tilde").unwrap();
        let p = BoundCredentialPlaceholder::derive(
            &k,
            &env,
            &CredentialId::parse("cred-tilde").unwrap(),
            None,
        );
        let host = BoundHost::parse("forge.example.com", &ReservedHosts::default()).unwrap();

        for username in ["~root", "~", "-bot"] {
            let entry = BoundCredentialGitEntry::new(host.clone(), username, p.clone())
                .expect("username is valid under Presentation::basic");
            let helper = bound_git_credential_helper(&entry.username, &entry.placeholder);
            assert_eq!(
                helper,
                format!(
                    "!f() {{ test \"$1\" = get && printf -- 'username=%s\\npassword=%s\\n' '{username}' '{}'; }}; f",
                    p.as_str()
                )
            );

            #[cfg(unix)]
            {
                let script = helper.strip_prefix('!').expect("git shell helper prefix");
                let output = std::process::Command::new("/bin/sh")
                    .arg("-c")
                    .arg(format!("{script} get"))
                    .output()
                    .expect("run /bin/sh helper");
                assert!(output.status.success(), "helper failed for {username}");
                assert_eq!(
                    String::from_utf8(output.stdout).unwrap(),
                    format!("username={username}\npassword={}\n", p.as_str()),
                    "tilde or option expansion occurred for {username}"
                );
            }
        }
    }
}
