//! What an [`OpenAiBroker`]'s sealed agent logins carry, and the only ways
//! to set it (#3999, #4002).
//!
//! Real Claude, Codex and Antigravity tokens never leave the broker: only a
//! broker paired with the environment's front door seals a login, and it seals
//! placeholders only. Every other broker fails closed before any lease.

use super::{BrokerLeaseProvider, BrokerUpstreamTransport, OpenAiBroker};

/// What this broker's sealed agent logins carry (#3999, #4002).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoginDelivery {
    /// Serving beside the environment's front door: placeholders, never the
    /// sign-in's tokens.
    Placeholder,
    /// Not paired with a front door (a local VM started without interception,
    /// a restarted broker whose front door socket is gone, or an owner
    /// delegation that declared no front door): no login, never the sign-in's
    /// tokens (#3999, #4002).
    Refused,
    /// A hosted Sandbox's epoch whose Pod is stored as not intercepted: no
    /// login, never the sign-in's tokens (#4002). The daemon removes the
    /// login it wrote earlier on the denial.
    #[cfg(feature = "platform")]
    NotIntercepted,
}

impl LoginDelivery {
    /// The closed reason a login is refused with before any lease, or `None`
    /// when this broker seals placeholder logins beside a front door.
    pub(crate) const fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Placeholder => None,
            Self::Refused => Some("front_door_not_paired"),
            #[cfg(feature = "platform")]
            Self::NotIntercepted => Some("hosted_not_intercepted"),
        }
    }
}

impl<P, U> OpenAiBroker<P, U>
where
    P: BrokerLeaseProvider + 'static,
    U: BrokerUpstreamTransport + 'static,
{
    /// What this broker's sealed agent logins carry.
    pub(crate) fn login_delivery(&self) -> LoginDelivery {
        self.login_delivery
    }

    /// This broker serves beside the environment's front door. Only
    /// [`crate::run_admitted_credential_bridges`], before either session
    /// serves, and an intercepted hosted epoch or a delegation epoch whose
    /// admitted Open declared a front door (#4909), at admission, call it; no
    /// request can turn it on or off.
    pub(crate) fn paired_with_front_door(mut self) -> Self {
        self.login_delivery = LoginDelivery::Placeholder;
        self
    }

    /// Explicitly mark this broker as refusing every agent login because it is
    /// not paired with a front door (#3999, #4002). This is also the default
    /// for a newly constructed broker.
    pub fn with_agent_logins_refused(mut self) -> Self {
        self.login_delivery = LoginDelivery::Refused;
        self
    }

    /// This broker serves a hosted epoch whose Pod is stored as not
    /// intercepted: it seals no agent login (#4002). Only the platform
    /// bridge's admission of a relayed epoch calls it.
    #[cfg(feature = "platform")]
    pub(crate) fn not_intercepted(mut self) -> Self {
        self.login_delivery = LoginDelivery::NotIntercepted;
        self
    }
}
