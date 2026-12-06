//! Per-boot decision for intercepting agent hosts in local VMs (#3999, #4002).
//! Interception is unconditionally on for every local VM boot that can
//! intercept; the temporary `egress-intercept` rollback file is retired.
//! The supervisor evaluates each boot once and logs what it started with.

use super::seed_placeholders::PlatformPlaceholdersRefusal;
use crate::control::v1;
use crate::diagnostic_log::{self, DiagnosticLog, LogField};

/// Why a boot does not intercept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Skipped {
    NoCredentialBroker,
    PlatformCredentials,
    AuthorityPredatesBootSecrets,
}

impl Skipped {
    /// Its name in the supervisor's log.
    fn name(self) -> &'static str {
        match self {
            Self::NoCredentialBroker => "no_credential_broker",
            Self::PlatformCredentials => "platform_credentials",
            Self::AuthorityPredatesBootSecrets => "authority_predates_boot_secrets",
        }
    }

    fn reason(self) -> v1::InterceptionReason {
        match self {
            Self::NoCredentialBroker => v1::InterceptionReason::NoCredentials,
            Self::PlatformCredentials => v1::InterceptionReason::PlatformCredentials,
            Self::AuthorityPredatesBootSecrets => v1::InterceptionReason::CredentialServiceOutdated,
        }
    }
}

/// What one boot starts with (#4912): its runner reports it while the boot
/// runs, so `cw info` and the start result can say it.
fn interception(skipped: Option<Skipped>) -> v1::Interception {
    let (state, reason) = match skipped {
        None => (
            v1::InterceptionState::Intercepted,
            v1::InterceptionReason::Unspecified,
        ),
        Some(skipped) => (v1::InterceptionState::NotIntercepted, skipped.reason()),
    };
    v1::Interception {
        state: state as i32,
        reason: reason as i32,
    }
}

/// Decide interception for one boot of `broker`'s environment, log what the
/// boot starts with, and return it. The front door serves only through the
/// boot's local credential broker, so a boot with no broker does not
/// intercept, and the log and the boot's report say why. A boot whose
/// credentials come from the platform intercepts only where its relay can
/// serve the front door: against an authority that joins the platform's
/// front-door session (#4909), on Linux and macOS alike (#6191). Where it
/// can't, the boot is refused instead (#6280).
pub(super) fn for_boot(
    log: Option<&DiagnosticLog>,
    broker: &super::CredentialBrokerEnsureRequest,
    authority: AuthorityServes,
) -> Result<v1::Interception, PlatformPlaceholdersRefusal> {
    decide(
        log,
        broker.environment_generation,
        broker.enabled,
        broker.platform.is_some(),
        authority,
    )
}

fn decide(
    log: Option<&DiagnosticLog>,
    environment_generation: u64,
    has_broker: bool,
    platform: bool,
    authority: AuthorityServes,
) -> Result<v1::Interception, PlatformPlaceholdersRefusal> {
    let skipped = skipped(has_broker, platform, authority);
    let generation = ("generation", LogField::Count(environment_generation));
    match skipped {
        Some(reason) => diagnostic_log::record(
            log,
            "egress_intercept",
            &[generation, ("skipped", LogField::Name(reason.name()))],
        ),
        None => diagnostic_log::record(log, "egress_intercept", &[generation]),
    }
    match platform_refusal(platform, skipped, authority) {
        Some(refusal) => Err(refusal),
        None => Ok(interception(skipped)),
    }
}

/// Why a platform boot is refused rather than started without interception
/// (#6280): it would lose front-door interception and fail closed on logins
/// (#4002). A reachable authority that can't serve the front door is an older
/// one, and gets the step that replaces it; one that can't be reached gets
/// the step to start again. `None` for a boot that intercepts and a local
/// profile's boot.
fn platform_refusal(
    platform: bool,
    skipped: Option<Skipped>,
    authority: AuthorityServes,
) -> Option<PlatformPlaceholdersRefusal> {
    if !platform || skipped.is_none() {
        None
    } else if authority.reachable {
        Some(PlatformPlaceholdersRefusal::Unsupported)
    } else {
        Some(PlatformPlaceholdersRefusal::Unavailable(
            tonic::Code::Unavailable,
        ))
    }
}

/// What the running credential authority serves that interception needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AuthorityServes {
    /// The supervisor reached it to ask.
    pub(super) reachable: bool,
    /// It carries a boot's secrets to its brokers (#3999).
    pub(super) boot_secrets: bool,
    /// It joins a platform delegation's front-door session (#4909).
    pub(super) front_door_delegation: bool,
}

/// Why a boot does not intercept, if it doesn't. A boot whose running
/// authority predates boot secrets would get brokers that can never pair, so
/// it starts without interception instead (#3999). A platform boot's relay
/// pairs with the front door before it confines, on Linux and macOS alike,
/// and serves it only against an authority that joins the platform's session
/// (#4909, #6191).
fn skipped(has_broker: bool, platform: bool, authority: AuthorityServes) -> Option<Skipped> {
    if !has_broker {
        Some(Skipped::NoCredentialBroker)
    } else if platform && !authority.front_door_delegation {
        Some(Skipped::PlatformCredentials)
    } else if !authority.boot_secrets {
        Some(Skipped::AuthorityPredatesBootSecrets)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETS_ONLY: AuthorityServes = AuthorityServes {
        reachable: true,
        boot_secrets: true,
        front_door_delegation: false,
    };
    const BOTH: AuthorityServes = AuthorityServes {
        reachable: true,
        boot_secrets: true,
        front_door_delegation: true,
    };
    const NEITHER: AuthorityServes = AuthorityServes {
        reachable: true,
        boot_secrets: false,
        front_door_delegation: false,
    };

    #[test]
    fn a_boot_intercepts_only_through_a_local_credential_broker() {
        let name = |skipped: Option<Skipped>| skipped.map(Skipped::name);
        assert_eq!(skipped(true, false, SECRETS_ONLY), None);
        assert_eq!(
            name(skipped(false, false, SECRETS_ONLY)),
            Some("no_credential_broker")
        );
        assert_eq!(
            name(skipped(false, true, BOTH)),
            Some("no_credential_broker")
        );
        assert_eq!(
            name(skipped(true, false, AuthorityServes::default())),
            Some("authority_predates_boot_secrets")
        );
    }

    /// A platform boot intercepts only against an authority that joins the
    /// platform's front-door session (#4909), on macOS as on Linux: a Mac
    /// that skipped it got real logins (#6191).
    #[test]
    fn a_platform_boot_intercepts_only_where_its_relay_serves_the_front_door() {
        assert_eq!(
            skipped(true, true, SECRETS_ONLY),
            Some(Skipped::PlatformCredentials)
        );
        assert_eq!(skipped(true, true, BOTH), None);
    }

    /// A platform boot that would start without interception is refused
    /// instead, for every reason it could skip (#6280), and named for what
    /// the person does next. A local profile's boot keeps its skips.
    #[test]
    fn a_platform_boot_that_would_skip_interception_is_refused() {
        use PlatformPlaceholdersRefusal::{Unavailable, Unsupported};
        let refusal = |has_broker, platform, authority| {
            platform_refusal(
                platform,
                skipped(has_broker, platform, authority),
                authority,
            )
        };
        // An authority that predates front-door delegation, or boot secrets.
        assert_eq!(refusal(true, true, SECRETS_ONLY), Some(Unsupported));
        assert_eq!(refusal(true, true, NEITHER), Some(Unsupported));
        // No broker: a platform binding always asks for one, but the rule
        // doesn't lean on that.
        assert_eq!(refusal(false, true, BOTH), Some(Unsupported));
        // An authority the supervisor couldn't reach to ask.
        assert_eq!(
            refusal(true, true, AuthorityServes::default()),
            Some(Unavailable(tonic::Code::Unavailable))
        );
        assert_eq!(refusal(true, true, BOTH), None);
        for authority in [NEITHER, SECRETS_ONLY, AuthorityServes::default()] {
            assert_eq!(refusal(true, false, authority), None);
            assert_eq!(refusal(false, false, authority), None);
        }
    }

    /// The boot's report says what its log says (#4912): intercepted when no
    /// skip applies, and each skip as its reason.
    #[test]
    fn a_boot_reports_what_it_starts_with() {
        use v1::{InterceptionReason as Reason, InterceptionState as State};
        let report = |skipped| {
            let interception = interception(skipped);
            (
                State::try_from(interception.state).unwrap(),
                Reason::try_from(interception.reason).unwrap(),
            )
        };
        assert_eq!(report(None), (State::Intercepted, Reason::Unspecified));
        for (skip, reason) in [
            (Skipped::NoCredentialBroker, Reason::NoCredentials),
            (Skipped::PlatformCredentials, Reason::PlatformCredentials),
            (
                Skipped::AuthorityPredatesBootSecrets,
                Reason::CredentialServiceOutdated,
            ),
        ] {
            assert_eq!(report(Some(skip)), (State::NotIntercepted, reason));
        }
    }

    /// `for_boot` logs the boot's decision with no switch file consulted
    /// (#4002 L5).
    #[test]
    fn for_boot_logs_interception_without_reading_a_switch_file() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let log = diagnostic_log::DiagnosticLog::adopt(file.reopen().unwrap()).unwrap();
        let report = decide(Some(&log), 4, true, false, SECRETS_ONLY).unwrap();
        assert_eq!(report.state, v1::InterceptionState::Intercepted as i32);
        let report = decide(Some(&log), 4, false, false, SECRETS_ONLY).unwrap();
        assert_eq!(report.state, v1::InterceptionState::NotIntercepted as i32);
        let text = std::fs::read_to_string(file.path()).unwrap();
        let events: Vec<&str> = text
            .lines()
            .map(|line| line.split_once(" event=").unwrap().1)
            .collect();
        assert_eq!(
            events,
            [
                "egress_intercept generation=4",
                "egress_intercept generation=4 skipped=no_credential_broker",
            ]
        );
    }
}
