//! How the platform ends a sandbox's create, start or run on its own, by
//! `environments.error_code`, and the words its user reads.

/// `environments.error_code` of a running sandbox whose Pod failed, until it runs
/// again (#3772). Says nothing of why: that isn't known here.
pub const SANDBOX_STOPPED_ERROR_CODE: &str = "sandbox_stopped";
/// The user's message for [`SANDBOX_STOPPED_ERROR_CODE`]. A failed Pod leaves its
/// volume, and reconcile brings the sandbox back on it, so this is true of this
/// path only: a lost node is not this path.
pub const SANDBOX_STOPPED_MESSAGE: &str = "This sandbox stopped unexpectedly and is restarting. Its files are safe; running processes were lost.";
/// `environments.error_code` of a running sandbox whose runtime is being
/// replaced, until it runs again (#4311): it is `starting`, not `running`, while
/// no runtime serves it.
pub const SANDBOX_REPLACING_ERROR_CODE: &str = "sandbox_replacing";
/// The user's message for [`SANDBOX_REPLACING_ERROR_CODE`].
pub const SANDBOX_REPLACING_MESSAGE: &str = "This sandbox's runtime is being replaced and it is restarting. Its files are safe; running processes were lost.";
/// `environments.error_code` of a sandbox running again after either, until its
/// next start or stop: nothing else would tell its user their processes went.
pub const SANDBOX_RESTARTED_ERROR_CODE: &str = "sandbox_restarted";

/// `environments.error_code` of a create or start the cluster had no room for.
pub const NO_CAPACITY_ERROR_CODE: &str = "no_capacity";

/// `environments.error_code` of a create or start refused because a node was
/// cordoned, rebooting, NotReady, or otherwise unavailable for maintenance
/// (#6994).
pub const NODE_MAINTENANCE_ERROR_CODE: &str = "node_maintenance";

/// How long a transient scheduling refusal (`no_capacity` or `node_maintenance`)
/// stays shown on a stopped sandbox before aging out (#6994).
pub const TRANSIENT_SCHEDULING_ERROR_TTL: std::time::Duration =
    std::time::Duration::from_secs(15 * 60);

/// `environments.error_code` of a create whose workspace container could not
/// start. Its `error_reason` carries the container, the kubelet's reason and
/// its message, which say whether the image or the node is at fault.
pub const CONTAINER_START_FAILED_ERROR_CODE: &str = "container_start_failed";

/// `environments.error_code` of a create whose Pod's front door doesn't serve
/// every host its selection needs (#6290). Its `error_reason` names them.
pub const FRONT_DOOR_HOSTS_UNSERVED_ERROR_CODE: &str = "front_door_hosts_unserved";

/// `environments.error_code` of a create whose selection holds a host-bound
/// secret sent to a host the deployment has reserved since it was bound
/// (#4003). Its `error_reason` names the host and the key.
pub const BOUND_HOST_RESERVED_ERROR_CODE: &str = "bound_host_reserved";

/// `environments.error_code` of a create whose selection has two values naming
/// one host: two host-bound secrets, or one and a selected credential (#4003).
/// Its `error_reason` names the host and both.
pub const BOUND_HOST_CONFLICT_ERROR_CODE: &str = "bound_host_conflict";

/// `environments.error_code` of a create whose selected bound secrets name
/// more hosts than one environment carries (#4003). Its `error_reason` names
/// the keys.
pub const TOO_MANY_BOUND_HOSTS_ERROR_CODE: &str = "too_many_bound_hosts";

/// Why the platform ended a create that never ran, which nothing retries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailedCreate {
    ContainerStart,
    FrontDoorHostsUnserved,
    BoundHostReserved,
    BoundHostConflict,
    TooManyBoundHosts,
}

impl FailedCreate {
    /// Its `environments.error_code`.
    pub fn code(self) -> &'static str {
        self.code_and_phase().0
    }

    pub(super) fn code_and_phase(self) -> (&'static str, &'static str) {
        match self {
            Self::ContainerStart => (
                CONTAINER_START_FAILED_ERROR_CODE,
                "lifecycle_container_start_failed",
            ),
            Self::FrontDoorHostsUnserved => (
                FRONT_DOOR_HOSTS_UNSERVED_ERROR_CODE,
                "lifecycle_front_door_hosts_unserved",
            ),
            Self::BoundHostReserved => (
                BOUND_HOST_RESERVED_ERROR_CODE,
                "lifecycle_bound_host_reserved",
            ),
            Self::BoundHostConflict => (
                BOUND_HOST_CONFLICT_ERROR_CODE,
                "lifecycle_bound_host_conflict",
            ),
            Self::TooManyBoundHosts => (
                TOO_MANY_BOUND_HOSTS_ERROR_CODE,
                "lifecycle_too_many_bound_hosts",
            ),
        }
    }
}

/// How a create or a start ends when the scheduler refuses its Pod for lack of
/// room or node maintenance (#3635, #6994).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoCapacityRefusal {
    pub code: &'static str,
    pub message: &'static str,
    pub state: &'static str,
    pub desired_state: &'static str,
}

impl NoCapacityRefusal {
    /// The create handler also resumes a start and retries an errored sandbox,
    /// so only one that never ran may be destroyed; any other keeps its files.
    pub fn for_create(never_ran: bool) -> Self {
        Self::for_create_kind(
            never_ran,
            crate::sandbox::client::SchedulingRefusalKind::NoCapacity,
        )
    }

    /// Selects the create or start refusal outcome for `kind`.
    pub fn for_create_kind(
        never_ran: bool,
        kind: crate::sandbox::client::SchedulingRefusalKind,
    ) -> Self {
        match (never_ran, kind) {
            (true, crate::sandbox::client::SchedulingRefusalKind::NoCapacity) => Self::CREATE,
            (false, crate::sandbox::client::SchedulingRefusalKind::NoCapacity) => Self::START,
            (true, crate::sandbox::client::SchedulingRefusalKind::NodeMaintenance) => {
                Self::MAINTENANCE_CREATE
            }
            (false, crate::sandbox::client::SchedulingRefusalKind::NodeMaintenance) => {
                Self::MAINTENANCE_START
            }
        }
    }

    /// Selects the start refusal outcome for `kind`.
    pub fn for_start_kind(kind: crate::sandbox::client::SchedulingRefusalKind) -> Self {
        Self::for_create_kind(false, kind)
    }

    /// A create leaves nothing behind: the next reconcile destroys it through
    /// the normal destroy, and it stops counting against quota now.
    pub const CREATE: Self = Self {
        code: NO_CAPACITY_ERROR_CODE,
        message: "No capacity right now. Try again shortly.",
        state: "error",
        desired_state: "destroyed",
    };
    /// A stopped sandbox's volume cannot leave its node, so it goes back to
    /// stopped, through the normal stop, with its files untouched.
    pub const START: Self = Self {
        code: NO_CAPACITY_ERROR_CODE,
        message: "The node holding this sandbox is full. Its files are safe. Try again shortly.",
        state: "stopping",
        desired_state: "stopped",
    };
    /// A create refused because cluster nodes are cordoned or rebooting.
    pub const MAINTENANCE_CREATE: Self = Self {
        code: NODE_MAINTENANCE_ERROR_CODE,
        message: "The cluster is temporarily unavailable for maintenance. Try again shortly.",
        state: "error",
        desired_state: "destroyed",
    };
    /// A stopped sandbox's volume is pinned to a node undergoing maintenance
    /// or rebooting; it goes back to stopped with its files untouched.
    pub const MAINTENANCE_START: Self = Self {
        code: NODE_MAINTENANCE_ERROR_CODE,
        message: "The node holding this sandbox is temporarily unavailable for maintenance. Its files are safe. Try again shortly.",
        state: "stopping",
        desired_state: "stopped",
    };
}

/// Whether `code` is a transient scheduling refusal on a stopped sandbox that
/// should clear once aged out or once the node recovers (#6994).
pub fn is_transient_scheduling_error_code(code: &str) -> bool {
    matches!(code, NO_CAPACITY_ERROR_CODE | NODE_MAINTENANCE_ERROR_CODE)
}

/// Whether a stopped sandbox's transient scheduling error has aged out as of
/// `now` (#6994). Only `stopped` sandboxes with `desired_state = "stopped"`
/// expire here; destroyed failed creates stay listed for their 24-hour window,
/// and non-transient errors stay until cleared.
pub fn transient_scheduling_error_expired(
    state: &str,
    desired_state: &str,
    error_code: Option<&str>,
    stopped_at: Option<chrono::DateTime<chrono::Utc>>,
    state_changed_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if state != "stopped" || desired_state != "stopped" {
        return false;
    }
    if !error_code.is_some_and(is_transient_scheduling_error_code) {
        return false;
    }
    let recorded_at = stopped_at
        .map(|stopped| stopped.max(state_changed_at))
        .unwrap_or(state_changed_at);
    let Ok(ttl) = chrono::Duration::from_std(TRANSIENT_SCHEDULING_ERROR_TTL) else {
        return false;
    };
    now.signed_duration_since(recorded_at) >= ttl
}

#[cfg(test)]
mod tests {
    use chrono::Duration as ChronoDuration;

    use super::*;
    use crate::sandbox::client::SchedulingRefusalKind;

    #[test]
    fn scheduling_refusal_outcomes_distinguish_maintenance_from_full() {
        let start_full = NoCapacityRefusal::for_start_kind(SchedulingRefusalKind::NoCapacity);
        assert_eq!(start_full.code, NO_CAPACITY_ERROR_CODE);
        assert!(start_full.message.contains("is full"));

        let start_maint = NoCapacityRefusal::for_start_kind(SchedulingRefusalKind::NodeMaintenance);
        assert_eq!(start_maint.code, NODE_MAINTENANCE_ERROR_CODE);
        assert_eq!(start_maint.state, "stopping");
        assert_eq!(start_maint.desired_state, "stopped");
        assert!(start_maint.message.contains("maintenance"));
        assert!(!start_maint.message.contains("is full"));

        let create_maint =
            NoCapacityRefusal::for_create_kind(true, SchedulingRefusalKind::NodeMaintenance);
        assert_eq!(create_maint.code, NODE_MAINTENANCE_ERROR_CODE);
        assert_eq!(create_maint.state, "error");
        assert_eq!(create_maint.desired_state, "destroyed");
        assert!(create_maint.message.contains("maintenance"));
    }

    #[test]
    fn transient_scheduling_error_expiry_applies_only_to_aged_stopped_sandboxes() {
        let now = chrono::Utc::now();
        let ttl = ChronoDuration::from_std(TRANSIENT_SCHEDULING_ERROR_TTL).unwrap();
        let recent = now - ttl + ChronoDuration::seconds(30);
        let expired = now - ttl - ChronoDuration::seconds(1);

        for code in [NO_CAPACITY_ERROR_CODE, NODE_MAINTENANCE_ERROR_CODE] {
            assert!(!transient_scheduling_error_expired(
                "stopped",
                "stopped",
                Some(code),
                Some(recent),
                recent,
                now,
            ));
            assert!(transient_scheduling_error_expired(
                "stopped",
                "stopped",
                Some(code),
                Some(expired),
                expired,
                now,
            ));
            // A fresh failed start on a sandbox whose prior stopped_at is old must not expire early.
            assert!(!transient_scheduling_error_expired(
                "stopped",
                "stopped",
                Some(code),
                Some(expired),
                recent,
                now,
            ));
            // Destroyed failed creates keep their 24h listing window.
            assert!(!transient_scheduling_error_expired(
                "destroyed",
                "destroyed",
                Some(code),
                None,
                expired,
                now,
            ));
            // Pending start or error state does not expire as a stopped notice.
            assert!(!transient_scheduling_error_expired(
                "stopped",
                "started",
                Some(code),
                Some(expired),
                expired,
                now,
            ));
            assert!(!transient_scheduling_error_expired(
                "error",
                "started",
                Some(code),
                None,
                expired,
                now,
            ));
        }

        // Non-transient errors never expire automatically.
        assert!(!transient_scheduling_error_expired(
            "stopped",
            "stopped",
            Some(CONTAINER_START_FAILED_ERROR_CODE),
            Some(expired),
            expired,
            now,
        ));
        assert!(!transient_scheduling_error_expired(
            "stopped",
            "stopped",
            None,
            Some(expired),
            expired,
            now,
        ));
    }
}

// ── Postgres store (port of pgstore.go, worker-used slice) ─────────────
