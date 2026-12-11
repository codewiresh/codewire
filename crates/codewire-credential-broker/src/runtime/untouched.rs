//! Whether a front-door request that carries none of this environment's
//! placeholders may be forwarded untouched (#5555; `SPEC.md`, "On an
//! intercepted host…"; interception design, section 3a).
//!
//! The broker never sees the network policy. Locally the supervisor, which
//! holds it, says at launch which bound hosts a rule allows; a host it does
//! not name is refused. Hosted, nobody says: the broker runs in the platform,
//! where a forward would leave past the Sandbox's own policy and `cw-egress`,
//! so it refuses every such request by its own rule. Each forward branch asks
//! here with the URL it would dial, never a name the request gives, and a
//! refused request is answered the same whatever it carried.
//!
//! Two exceptions, hosted only, where the binding selects the `github` slot:
//!
//! 1. A Git smart-HTTP request to `github.com` that carries no placeholder gets
//!    GitHub's own challenge instead of the refusal, so Git asks its credential
//!    helper, which answers with the placeholder (#4001; docs/dev/
//!    SECRETS-AND-CREDENTIALS.md, "GitHub, hosted"). Nothing is leased for it
//!    and nothing is sent upstream.
//! 2. An unauthenticated `GET` or `HEAD` to `github.com`'s public release
//!    download paths (`/<owner>/<repo>/releases/download/<tag…>/<asset>`,
//!    `/<owner>/<repo>/releases/latest/download/<asset>`, or
//!    `/<owner>/<repo>/releases/latest`), with no query, no body and zero
//!    credential headers, is forwarded without a lease or credential so public
//!    release installers receive GitHub's `302` and fetch the asset through the
//!    Sandbox's own egress (#7612).

use std::collections::BTreeSet;

use http::{HeaderMap, Method};
use url::Url;

use super::swap::CREDENTIAL_HEADERS;
use super::{BrokerRequestError, OpenAiBroker};
use crate::network::RouteHost;

/// Where an untouched forward may go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UntouchedForwards {
    /// To the hosts the policy's holder named as allowed by rule on 443,
    /// lowercase. A broker started without an answer has none.
    AllowedHosts(BTreeSet<String>),
    /// Nowhere: this broker runs in the platform. With `git_challenge`, the
    /// binding selects the `github` slot, so Git's smart-HTTP requests to
    /// `github.com` are challenged rather than refused
    /// ([`Self::challenges_git`]).
    Refused { git_challenge: bool },
}

impl Default for UntouchedForwards {
    fn default() -> Self {
        Self::AllowedHosts(BTreeSet::new())
    }
}

/// The only port an intercepted host is bound on.
const INTERCEPT_PORT: u16 = 443;

impl UntouchedForwards {
    /// `routed` is a forward to a routed origin, already admitted at the
    /// origin its session recorded, on Codex's model path and at the address
    /// the egress broker dialled; only such a forward may be allowed by a
    /// `*.` entry, and only one for a routed suffix, whatever the supervisor
    /// sent. A denied routed name never gets this far: the egress broker
    /// refuses its connection before any hand-off (`deny_beats_interception`).
    pub(crate) fn check(&self, target: &Url, routed: bool) -> Result<(), BrokerRequestError> {
        match self {
            Self::Refused { .. } => Err(BrokerRequestError::SelectedCredentialOnly),
            Self::AllowedHosts(hosts) => {
                let allowed = target.scheme() == "https"
                    && target.port_or_known_default() == Some(INTERCEPT_PORT)
                    && target.host_str().is_some_and(|host| {
                        let host = host.to_ascii_lowercase();
                        hosts.contains(&host)
                            || (routed
                                && codewire_access::routed_suffix(&host)
                                    .is_some_and(|suffix| hosts.contains(&format!("*.{suffix}"))))
                    });
                if allowed {
                    Ok(())
                } else {
                    Err(BrokerRequestError::NameNotAllowed)
                }
            }
        }
    }

    /// Whether this broker runs in hosted mode (refusing foreign credential
    /// forwards by default).
    pub(crate) fn is_hosted_refused(&self) -> bool {
        matches!(self, Self::Refused { .. })
    }

    /// Whether a request that carries no placeholder-shaped value gets
    /// GitHub's challenge (401, `WWW-Authenticate: Basic realm="GitHub"`)
    /// instead of [`Self::check`]'s answer. Only when all hold: this broker
    /// refuses untouched forwards and its binding selects the `github` slot;
    /// the host is `github.com`, never `api.github.com`; and the request is
    /// on Git's smart-HTTP grammar exactly ([`git_smart_http`]).
    pub(crate) fn challenges_git(
        &self,
        host: RouteHost,
        method: &Method,
        path: &str,
        query: Option<&str>,
    ) -> bool {
        matches!(
            self,
            Self::Refused {
                git_challenge: true
            }
        ) && host == RouteHost::GitHub
            && git_smart_http(method, path, query)
    }

    /// Whether an unauthenticated public GitHub release download may be
    /// forwarded without a lease or credential on a hosted broker whose
    /// binding selects the `github` slot (#7612; docs/dev/
    /// SECRETS-AND-CREDENTIALS.md, "GitHub, hosted"). Locally this returns
    /// `false` so [`Self::check`] keeps enforcing the local network policy.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn allows_public_github_release_download(
        &self,
        host: RouteHost,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: &[u8],
        streamed_body: bool,
    ) -> bool {
        matches!(
            self,
            Self::Refused {
                git_challenge: true
            }
        ) && host == RouteHost::GitHub
            && matches!(*method, Method::GET | Method::HEAD)
            && query.is_none_or(str::is_empty)
            && body.is_empty()
            && !streamed_body
            && !CREDENTIAL_HEADERS
                .iter()
                .any(|name| headers.contains_key(name))
            && public_github_release_path(path)
    }
}

/// Public GitHub release download paths admitted unauthenticated on
/// `github.com` (#7612):
/// - `/<owner>/<repo>/releases/download/<tag...>/<asset>` (1..=6 tag segments)
/// - `/<owner>/<repo>/releases/latest/download/<asset>`
/// - `/<owner>/<repo>/releases/latest`
pub(crate) fn public_github_release_path(path: &str) -> bool {
    if path.len() > 2048 || !path.starts_with('/') {
        return false;
    }
    let parts: Vec<&str> = path[1..].split('/').collect();
    match parts.as_slice() {
        [owner, repo, "releases", "latest"] => {
            valid_github_repo_segment(owner) && valid_github_repo_segment(repo)
        }
        [owner, repo, "releases", "latest", "download", asset] => {
            valid_github_repo_segment(owner)
                && valid_github_repo_segment(repo)
                && valid_release_path_segment(asset)
        }
        [owner, repo, "releases", "download", tail @ ..] if (2..=7).contains(&tail.len()) => {
            valid_github_repo_segment(owner)
                && valid_github_repo_segment(repo)
                && tail.iter().all(|part| valid_release_path_segment(part))
        }
        _ => false,
    }
}

fn valid_github_repo_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 128
        && !matches!(segment, "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_release_path_segment(segment: &str) -> bool {
    if segment.is_empty() || segment.len() > 256 {
        return false;
    }
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let (Some(&hi), Some(&lo)) = (bytes.get(index + 1), bytes.get(index + 2)) else {
                return false;
            };
            let (Some(hi), Some(lo)) = (hex_nibble(hi), hex_nibble(lo)) else {
                return false;
            };
            let value = (hi << 4) | lo;
            if value < 0x20 || value == 0x7f || matches!(value, b'/' | b'\\') {
                return false;
            }
            decoded.push(value);
            index += 3;
        } else {
            if !is_safe_release_raw_byte(byte) {
                return false;
            }
            decoded.push(byte);
            index += 1;
        }
    }
    decoded.as_slice() != b"." && decoded.as_slice() != b".."
}

fn is_safe_release_raw_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'_'
                | b'.'
                | b'~'
                | b'+'
                | b'@'
                | b':'
                | b','
                | b'('
                | b')'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'*'
                | b';'
                | b'='
        )
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The services Git's smart HTTP names: fetch and push.
const GIT_SERVICES: [&str; 2] = ["git-upload-pack", "git-receive-pack"];

/// Git's smart-HTTP grammar, exactly: `GET <repository>/info/refs` whose
/// whole query is `service=` and one of [`GIT_SERVICES`], or
/// `POST <repository>/<service>` with no query. Any other method, path
/// suffix or query is not Git's.
pub(crate) fn git_smart_http(method: &Method, path: &str, query: Option<&str>) -> bool {
    let under_repository = |suffix: &str| {
        path.strip_suffix(suffix)
            .is_some_and(|repository| repository.len() > 1)
    };
    if *method == Method::GET {
        under_repository("/info/refs")
            && query
                .and_then(|query| query.strip_prefix("service="))
                .is_some_and(|service| GIT_SERVICES.contains(&service))
    } else if *method == Method::POST {
        query.is_none()
            && GIT_SERVICES
                .iter()
                .any(|service| under_repository(&format!("/{service}")))
    } else {
        false
    }
}

impl<P, U> OpenAiBroker<P, U> {
    /// The bound hosts the environment's network policy allows by rule, as
    /// the local supervisor computed them from the same selection the egress
    /// broker enforces. An untouched forward to any other host is refused.
    pub fn with_network_policy_allowing_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.untouched_forwards = UntouchedForwards::AllowedHosts(
            hosts
                .into_iter()
                .map(|host| host.as_ref().to_ascii_lowercase())
                .collect(),
        );
        self
    }

    /// A hosted broker: no untouched forward, whatever the policy.
    pub fn with_untouched_forwards_refused(mut self) -> Self {
        self.untouched_forwards = UntouchedForwards::Refused {
            git_challenge: false,
        };
        self
    }

    /// A hosted broker whose binding selects the `github` slot: Git's
    /// smart-HTTP requests to `github.com` that carry no placeholder get
    /// GitHub's challenge rather than the refusal (#4001). Every other
    /// untouched forward stays refused.
    pub fn with_untouched_forwards_refused_challenging_git(mut self) -> Self {
        self.untouched_forwards = UntouchedForwards::Refused {
            git_challenge: true,
        };
        self
    }

    /// Before any untouched forward is dialled; `routed` as for
    /// [`UntouchedForwards::check`].
    pub(super) fn untouched_forward_allowed(
        &self,
        target: &Url,
        routed: bool,
    ) -> Result<(), BrokerRequestError> {
        self.untouched_forwards.check(target, routed)
    }
}

#[cfg(test)]
mod tests;
