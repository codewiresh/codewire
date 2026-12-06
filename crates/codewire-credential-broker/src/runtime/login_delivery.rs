//! What an [`OpenAiBroker`]'s sealed agent logins carry, and the only ways
//! to set it (#3999, #4002).

use super::{BrokerLeaseProvider, BrokerUpstreamTransport, OpenAiBroker};

/// What this broker's sealed agent logins carry (#3999, #4002).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoginDelivery {
    /// The sign-in's own tokens: the listed direct delivery exception, for an
    /// environment with no front door.
    Real,
    /// Serving beside the environment's front door: placeholders, never the
    /// sign-in's tokens.
    Placeholder,
    /// The environment was started with a front door this broker cannot
    /// pair with, such as after a restart within the generation: no login.
    Refused,
    /// A hosted Sandbox's epoch whose Pod is stored as not intercepted: no
    /// login, never the sign-in's tokens (#4002). The daemon removes the
    /// login it wrote earlier on the denial.
    #[cfg(feature = "platform")]
    NotIntercepted,
}

impl LoginDelivery {
    /// The closed reason a login is refused with before any lease, or `None`
    /// when this broker seals one.
    pub(crate) const fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Real | Self::Placeholder => None,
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

    /// This broker serves an environment started with a front door it cannot
    /// pair with, such as one restarted within the generation after its
    /// front door's socket is gone: it seals no agent login at all, never the
    /// sign-in's tokens in place of placeholders (#3999).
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
